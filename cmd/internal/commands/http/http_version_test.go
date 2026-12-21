package http_test

import (
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestHTTPVersionRequiresALPNOnRedirect(t *testing.T) {
	t.Parallel()

	var requests atomic.Int32
	target := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		writeHTTPTestString(t, w, r.Proto)
	}))
	// An empty (non-nil) list keeps httptest from advertising any ALPN.
	target.TLS = &tls.Config{MinVersion: tls.VersionTLS12, NextProtos: []string{}}
	target.StartTLS()
	t.Cleanup(target.Close)

	var redirected atomic.Bool
	origin := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirected.Store(true)
		assert.Equal(t, 2, r.ProtoMajor)
		http.Redirect(w, r, target.URL, http.StatusTemporaryRedirect)
	}))
	origin.EnableHTTP2 = true
	origin.StartTLS()
	t.Cleanup(origin.Close)

	stdout, _, err := executeRootStreams(t, "http", target.URL, "--insecure-no-verify")
	require.NoError(t, err)
	require.Equal(t, "HTTP/1.1", stdout, "auto permits an origin without ALPN")

	_, _, err = executeRootStreams(t, "http", origin.URL, "--http", "2", "--data", "payload", "--insecure-no-verify")
	require.ErrorContains(t, err, "ALPN")
	assert.True(t, redirected.Load(), "HTTP/2 request should reach the redirecting origin")
	assert.Equal(t, int32(1), requests.Load(), "forced HTTP/2 must not replay a POST over HTTP/1.1")
}

func TestHTTPVersionRejectsUnsupportedBeforeIO(t *testing.T) {
	t.Parallel()

	for _, version := range []string{"", "0.9", "1.0", "h2"} {
		t.Run(version, func(t *testing.T) {
			t.Parallel()

			input := &countingReader{source: strings.NewReader("credential")}
			output := filepath.Join(t.TempDir(), "output")
			require.NoError(t, os.WriteFile(output, []byte("preserved"), 0o600))
			_, _, err := executeHTTPStreamsWithInput(t, input, "http", "https://localhost", "--http", version,
				"--auth-bearer-file", "-", "--output", output)
			require.ErrorIs(t, err, errInvalidHTTPFlags)
			assert.Zero(t, input.reads.Load())
			data, readErr := os.ReadFile(output)
			require.NoError(t, readErr)
			assert.Equal(t, "preserved", string(data))
		})
	}
}

func TestHTTPVersionRejectsCleartextHTTP2ForwardProxy(t *testing.T) {
	t.Parallel()

	runHTTPProxyTest(t, func() {
		_, _, err := executeRootStreams(t, "http", "http://origin.test", "--http", "2", "--resolve", "origin.test:80:127.0.0.1")
		require.ErrorIs(t, err, errInvalidHTTPFlags)
		require.ErrorContains(t, err, "proxy")

		redirect := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "http://origin.test", http.StatusFound)
		}))
		redirect.Config.Protocols = new(http.Protocols)
		redirect.Config.Protocols.SetUnencryptedHTTP2(true)
		redirect.Start()
		t.Cleanup(redirect.Close)
		endpoint, err := url.Parse(redirect.URL)
		require.NoError(t, err)
		address := strings.TrimSuffix(endpoint.Host, ":"+endpoint.Port())
		endpoint.Host = "no-proxy.test:" + endpoint.Port()
		_, _, err = executeRootStreams(t, "http", endpoint.String(), "--http", "2", "--resolve", endpoint.Host+":"+address)
		require.ErrorContains(t, err, "proxy")
		assert.NotErrorIs(t, err, errInvalidHTTPFlags, "the first hop uses NO_PROXY")
	})
}

func TestHTTPVersionUsesCleartextHTTP2ThroughSOCKS(t *testing.T) {
	t.Parallel()

	for _, scheme := range []string{"socks5", "socks5h"} {
		t.Run(scheme, func(t *testing.T) {
			t.Parallel()

			runHTTPProxySchemeTest(t, scheme, func() {
				stdout, _, err := executeRootStreams(t, "http", "http://origin.test", "--http", "2", "--timeout", "5s")
				require.NoError(t, err)
				assert.Equal(t, "HTTP/2.0", stdout)
			})
		})
	}
}

func runHTTPProxyTest(t *testing.T, check func()) {
	t.Helper()
	runHTTPProxySchemeTest(t, "http", check)
}

// net/http caches environment proxy settings on first use. A fresh test process
// isolates these settings from other requests in the package.
func runHTTPProxySchemeTest(t *testing.T, scheme string, check func()) {
	t.Helper()
	if os.Getenv("SWYS_HTTP_PROXY_TEST") == t.Name() {
		check()
		return
	}
	proxy := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if scheme == "http" {
			t.Errorf("unexpected %s request to proxy", r.Method)
			return
		}
		writeHTTPTestString(t, w, r.Proto)
	}))
	if scheme != "http" {
		proxy.Config.Protocols = new(http.Protocols)
		proxy.Config.Protocols.SetUnencryptedHTTP2(true)
		proxy.Config.ConnState = func(conn net.Conn, state http.ConnState) {
			if state == http.StateNew {
				acceptSOCKSConnect(t, conn)
			}
		}
	}
	proxy.Start()
	t.Cleanup(proxy.Close)
	proxyURL := scheme + "://" + proxy.Listener.Addr().String()
	child := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^"+t.Name()+"$", "-test.count=1")
	child.Env = append(os.Environ(), "SWYS_HTTP_PROXY_TEST="+t.Name(),
		"HTTP_PROXY="+proxyURL, "http_proxy="+proxyURL, "HTTPS_PROXY="+proxyURL, "https_proxy="+proxyURL,
		"NO_PROXY=no-proxy.test", "no_proxy=no-proxy.test", "REQUEST_METHOD=")
	output, err := child.CombinedOutput()
	require.NoError(t, err, "proxy subprocess: %s", output)
}

// Answer the SOCKS5 greeting and CONNECT for origin.test:80, then let the
// HTTP/2 server act as the destination on the same connection.
func acceptSOCKSConnect(t *testing.T, conn net.Conn) {
	t.Helper()
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Errorf("set SOCKS handshake deadline: %v", err)
		return
	}
	for _, step := range []struct{ request, reply string }{
		{"\x05\x01\x00", "\x05\x00"},
		{"\x05\x01\x00\x03\x0borigin.test\x00\x50", "\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x50"},
	} {
		got := make([]byte, len(step.request))
		if _, err := io.ReadFull(conn, got); err != nil {
			t.Errorf("read SOCKS request: %v", err)
			return
		}
		if !assert.Equal(t, step.request, string(got)) {
			return
		}
		if _, err := io.WriteString(conn, step.reply); err != nil {
			t.Errorf("send SOCKS reply: %v", err)
			return
		}
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		t.Errorf("clear SOCKS handshake deadline: %v", err)
	}
}
