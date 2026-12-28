package http_test

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sosheskaz/swys/cmd/internal/testcmd"
)

func TestHTTPTraceRejectedBeforeCertificate(t *testing.T) {
	t.Parallel()
	server, udp := fullAutoListeners(t, func(http.ResponseWriter, *http.Request) {
		t.Error("request sent after rejected handshake")
	})
	server.TLS = &tls.Config{
		MinVersion: tls.VersionTLS13,
		GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
			return nil, context.Canceled
		},
	}
	server.StartTLS()
	h3 := &http3.Server{TLSConfig: server.TLS.Clone(), Handler: server.Config.Handler}
	done := make(chan error, 1)
	go func() { done <- h3.Serve(udp) }()
	t.Cleanup(func() {
		assert.NoError(t, h3.Close())
		assert.ErrorIs(t, <-done, http.ErrServerClosed)
	})

	for _, mode := range []string{"auto", "3"} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			stdout, trace, err := executeRootStreams(t, "http", server.URL, "--http", mode, "--trace", "--format", "json")
			require.ErrorContains(t, err, "internal error")
			assertIncompleteTLSHandshake(t, trace)
			envelope := decodeHTTPEnvelope(t, stdout)
			assert.False(t, envelope.Complete)
			assert.Empty(t, envelope.Trace)
			assert.NotEmpty(t, envelope.Error)
		})
	}
}

func TestHTTPFullAutoWithSilentUDP(t *testing.T) {
	t.Parallel()

	for _, protocol := range []string{"HTTP/1.1", "HTTP/2.0"} {
		t.Run(protocol, func(t *testing.T) {
			t.Parallel()

			server, _ := fullAutoListeners(t, func(w http.ResponseWriter, r *http.Request) {
				writeHTTPTestString(t, w, r.Proto)
			})
			server.EnableHTTP2 = protocol == "HTTP/2.0"
			server.StartTLS()

			body, trace, err := executeRootStreams(t, "http", server.URL, "--http", "fullauto",
				"--insecure-no-verify", "--timeout", "5s", "--trace")
			require.NoError(t, err, "trace: %s", trace)
			assert.Equal(t, protocol, body)
			assert.Regexp(t, `(?m)^\s*verified\s+false \(verify TLS peer: .+\)$`, trace)
			assert.NotContains(t, trace, "not completed")
			assert.Regexp(t, `(?m)^\s*network\s+tcp[46]?$`, trace)
		})
	}
}

func TestHTTPFullAutoWithHTTP2Disabled(t *testing.T) {
	t.Setenv("GODEBUG", "http2client=0")
	server, _ := fullAutoListeners(t, func(w http.ResponseWriter, r *http.Request) {
		writeHTTPTestString(t, w, r.Proto)
	})
	server.EnableHTTP2 = true
	server.StartTLS()

	body, _, err := executeRootStreams(t, "http", server.URL, "--http", "fullauto",
		"--insecure-no-verify", "--timeout", "5s")
	require.NoError(t, err)
	assert.Equal(t, "HTTP/1.1", body)
}

func TestHTTPFullAutoWebSocketUpgrade(t *testing.T) {
	t.Parallel()

	server, _ := fullAutoListeners(t, func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "websocket", r.Header.Get("Upgrade"))
		writeHTTPTestString(t, w, r.Proto)
	})
	server.EnableHTTP2 = true
	server.StartTLS()

	body, _, err := executeRootStreams(t, "http", server.URL, "--http", "fullauto",
		"-H", "Connection: Upgrade", "-H", "Upgrade: websocket", "--insecure-no-verify", "--timeout", "5s")
	require.NoError(t, err)
	assert.Equal(t, "HTTP/1.1", body)
}

func TestHTTPFullAutoPacketSizeIgnoresTCPOnlyRequests(t *testing.T) {
	t.Parallel()
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeHTTPTestString(t, w, r.Proto)
	}))
	t.Cleanup(server.Close)
	config := filepath.Join(t.TempDir(), "config.toml")
	require.NoError(t, os.WriteFile(config, []byte("http.quic-initial-packet-size=1199"), 0o600))
	for _, flags := range [][]string{
		{"-H", "Connection: Upgrade", "-H", "Upgrade: websocket"},
		{"--method", http3.MethodGet0RTT},
	} {
		args := append([]string{"--config", config, "http", server.URL, "--http", "fullauto", "--insecure-no-verify", "--follow=false"}, flags...)
		body, _, err := executeRootStreams(t, args...)
		require.NoError(t, err, "%v", flags)
		assert.Equal(t, "HTTP/1.1", body, "%v", flags)
		_, _, err = executeRootStreams(t, append(args, "--quic-initial-packet-size", "1252")...)
		require.ErrorContains(t, err, "--quic-initial-packet-size", "%v", flags)
	}
}

func TestHTTPFullAutoRacesHandshakesBeforeStreamingOnce(t *testing.T) {
	t.Parallel()

	const payload = "stream from stdin"
	var requests atomic.Int32
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.URL.Path == "/reject" {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		assert.Equal(t, http.MethodPost, r.Method)
		data, err := io.ReadAll(r.Body)
		assert.NoError(t, err)
		assert.Equal(t, payload, string(data))
		writeHTTPTestString(t, w, r.Proto)
	})

	// Neither handshake may finish until both ClientHellos have arrived.
	tcpHello, quicHello := make(chan struct{}), make(chan struct{})
	sawTCP := sync.OnceFunc(func() { close(tcpHello) })
	sawQUIC := sync.OnceFunc(func() { close(quicHello) })
	server, udp := fullAutoListeners(t, handler)
	server.EnableHTTP2 = true
	server.TLS = &tls.Config{
		MinVersion: tls.VersionTLS13,
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			other := quicHello
			if slices.Contains(hello.SupportedProtos, "h3") {
				sawQUIC()
				other = tcpHello
			} else {
				sawTCP()
			}
			select {
			case <-other:
				return nil, nil //nolint:nilnil // nil directs TLS to continue with the existing configuration
			case <-time.After(5 * time.Second):
				t.Error("missing competing handshake")
				return nil, context.DeadlineExceeded
			}
		},
	}
	server.StartTLS()
	h3 := &http3.Server{Handler: handler, TLSConfig: server.TLS.Clone()}
	done := make(chan error, 1)
	go func() { done <- h3.Serve(udp) }()
	t.Cleanup(func() {
		assert.NoError(t, h3.Close())
		assert.ErrorIs(t, <-done, http.ErrServerClosed)
	})

	body, trace, err := executeHTTPStreamsWithInput(t, strings.NewReader(payload),
		"rest", server.URL, "--http", "fullauto", "--input", "-", "--insecure-no-verify", "--timeout", "10s", "--trace")
	require.NoError(t, err, "trace: %s", trace)
	require.Contains(t, []string{"HTTP/2.0", "HTTP/3.0"}, body)
	network, alpn := "tcp", "h2"
	if body == "HTTP/3.0" {
		network, alpn = "udp", "h3"
	}
	assert.Equal(t, int32(1), requests.Load())
	assert.Regexp(t, `(?m)^\s*network\s+`+network+`[46]?$`, trace)
	assert.Regexp(t, `(?m)^\s*alpn\s+`+alpn+`$`, trace)
	assert.Regexp(t, `(?m)^\s*attempt\s+`+network+`[46]? .*selected$`, trace)
	assert.Equal(t, 1, strings.Count(trace, ", selected"), "trace: %s", trace)

	// Even a replayable request must not switch protocols on application failure.
	_, _, err = executeRootStreams(t, "rest", server.URL+"/reject", "--http", "fullauto", "--data", payload, "--insecure-no-verify", "--timeout", "10s")
	require.ErrorContains(t, err, "503")
	assert.Equal(t, int32(2), requests.Load(), "a rejected request was replayed")
}

func TestHTTPFullAutoAuthenticatesBeforeUploading(t *testing.T) {
	t.Parallel()

	address, identity := startHTTP3Server(t, func(http.ResponseWriter, *http.Request) {
		t.Error("received a request despite the certificate mismatch")
	})
	input := &countingReader{source: strings.NewReader("private")}
	_, _, err := executeHTTPStreamsWithInput(t, input, "http", address, "--http", "fullauto",
		"--ca", identity.caCert, "--servername", "wrong.test", "--input", "-", "--timeout", "5s")
	require.ErrorContains(t, err, "wrong.test")
	assert.Zero(t, input.reads.Load())
}

func TestHTTPFullAutoRedirects(t *testing.T) {
	t.Parallel()

	var quicConnections atomic.Int32
	config := &quic.Config{
		GetConfigForClient: func(*quic.ClientInfo) (*quic.Config, error) {
			quicConnections.Add(1)
			return &quic.Config{}, nil
		},
	}
	address, identity := startHTTP3ServerWithConfig(t, config, func(w http.ResponseWriter, r *http.Request) {
		writeHTTPTestString(t, w, r.Proto)
	})
	cert, err := tls.LoadX509KeyPair(identity.serverCert, identity.serverKey)
	require.NoError(t, err)
	server, _ := fullAutoListeners(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			http.Redirect(w, r, "/same-origin", http.StatusFound)
			return
		}
		http.Redirect(w, r, "https://"+address, http.StatusFound)
	})
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}}
	server.StartTLS()
	host, port, err := net.SplitHostPort(server.Listener.Addr().String())
	require.NoError(t, err)
	authority := net.JoinHostPort("127.0.0.2", port)
	body, trace, err := executeRootStreams(t, "http", authority, "--http", "fullauto",
		"--ca", identity.caCert, "--servername", "localhost", "--resolve", authority+":"+host, "--timeout", "5s", "--trace")
	require.NoError(t, err, "trace: %s", trace)
	require.Equal(t, "HTTP/3.0", body)
	assert.Equal(t, int32(1), quicConnections.Load(), "the request must use the winning QUIC connection")
	assert.Regexp(t, `(?m)^\s*connection\s+reused$`, trace)
	assert.Regexp(t, `(?m)^\s*alpn\s+h3$`, trace)
	assert.Regexp(t, `(?m)^\s*verified\s+true$`, trace)
}

func TestHTTPFullAutoPacketSizeFollowsRedirectPolicy(t *testing.T) {
	t.Parallel()
	quicAddr, _ := startHTTP3Server(t, func(w http.ResponseWriter, r *http.Request) {
		writeHTTPTestString(t, w, r.Proto)
	})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://"+quicAddr, http.StatusFound)
	}))
	t.Cleanup(server.Close)
	config := filepath.Join(t.TempDir(), "config.toml")
	require.NoError(t, os.WriteFile(config, []byte("http.quic-initial-packet-size=1199\nhttp.follow=false"), 0o600))
	args := []string{"--config", config, "http", server.URL, "--http", "fullauto", "--insecure-no-verify"}
	body, _, err := executeRootStreams(t, args...)
	require.NoError(t, err)
	assert.Contains(t, body, "Found")
	_, _, err = executeRootStreams(t, append(args, "--quic-initial-packet-size", "1252")...)
	require.ErrorIs(t, err, errInvalidHTTPFlags)
	require.ErrorContains(t, err, "--quic-initial-packet-size")
	_, _, err = executeRootStreams(t, append(args, "--follow=true", "--max-redirects", "0")...)
	require.ErrorContains(t, err, "maximum of 0 redirects exceeded")
	_, _, err = executeRootStreams(t, append(args, "--follow=true")...)
	require.ErrorContains(t, err, "quic-initial-packet-size")
	body, _, err = executeRootStreams(t, append(args, "--follow=true", "--quic-initial-packet-size", "1252")...)
	require.NoError(t, err)
	assert.Equal(t, "HTTP/3.0", body)
}

func TestHTTPFullAutoHonorsHTTPSProxy(t *testing.T) {
	t.Parallel()

	// net/http caches proxy settings. Start the client in a fresh process.
	if port := os.Getenv("SWYS_FULLAUTO_PROXY_PORT"); port != "" {
		authority := net.JoinHostPort("origin.test", port)
		config := filepath.Join(t.TempDir(), "config.toml")
		require.NoError(t, os.WriteFile(config, []byte("network.quic-initial-packet-size=1199"), 0o600))
		args := []string{
			"--config", config, "http", authority, "--http", "fullauto", "--trace", "--follow=false",
			"--resolve", authority + ":127.0.0.1", "--insecure-no-verify", "--timeout", "5s",
		}
		_, trace, err := executeRootStreams(t, args...)
		require.ErrorContains(t, err, "Forbidden")
		require.NotContains(t, trace, "udp")
		_, _, err = executeRootStreams(t, append(args, "--quic-initial-packet-size", "1252")...)
		require.ErrorIs(t, err, errInvalidHTTPFlags)
		require.ErrorContains(t, err, "--quic-initial-packet-size")
		return
	}
	address, _ := startHTTP3Server(t, func(http.ResponseWriter, *http.Request) {
		t.Error("fullauto bypassed the proxy")
	})
	_, port, err := net.SplitHostPort(address)
	require.NoError(t, err)
	var requests atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, http.MethodConnect, r.Method)
		assert.Equal(t, net.JoinHostPort("origin.test", port), r.Host)
		requests.Add(1)
		w.WriteHeader(http.StatusForbidden)
	}))
	t.Cleanup(proxy.Close)
	child := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^"+t.Name()+"$")
	child.Env = append(os.Environ(), "SWYS_FULLAUTO_PROXY_PORT="+port, "HTTPS_PROXY="+proxy.URL,
		"https_proxy="+proxy.URL, "NO_PROXY=", "no_proxy=")
	output, err := child.CombinedOutput()
	require.NoError(t, err, "proxy subprocess: %s", output)
	assert.EqualValues(t, 1, requests.Load())
}

func fullAutoListeners(t *testing.T, handler http.HandlerFunc) (*httptest.Server, net.PacketConn) {
	t.Helper()
	server := httptest.NewUnstartedServer(handler)
	// Replace httptest's TCP-only listener before starting TLS.
	require.NoError(t, server.Listener.Close())
	tcp, udp := testcmd.ListenLocalTCPAndUDP(t)
	server.Listener = tcp
	t.Cleanup(server.Close)
	t.Cleanup(func() { assert.NoError(t, udp.Close()) })
	return server, udp
}
