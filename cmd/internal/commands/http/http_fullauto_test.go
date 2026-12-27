package http_test

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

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

func TestHTTPFullAutoHonorsHTTPSProxy(t *testing.T) {
	t.Parallel()

	// net/http caches proxy settings. Start the client in a fresh process.
	if port := os.Getenv("SWYS_FULLAUTO_PROXY_PORT"); port != "" {
		authority := net.JoinHostPort("origin.test", port)
		_, trace, err := executeRootStreams(t, "http", authority, "--http", "fullauto", "--trace",
			"--resolve", authority+":127.0.0.1", "--insecure-no-verify", "--timeout", "5s")
		require.ErrorContains(t, err, "Forbidden")
		require.NotContains(t, trace, "udp")
		return
	}
	address, _ := startHTTP3Server(t, func(http.ResponseWriter, *http.Request) {
		t.Error("fullauto bypassed the proxy")
	})
	_, port, err := net.SplitHostPort(address)
	require.NoError(t, err)
	var contacted atomic.Bool
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, http.MethodConnect, r.Method)
		assert.Equal(t, net.JoinHostPort("origin.test", port), r.Host)
		contacted.Store(true)
		w.WriteHeader(http.StatusForbidden)
	}))
	t.Cleanup(proxy.Close)
	child := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^"+t.Name()+"$")
	child.Env = append(os.Environ(), "SWYS_FULLAUTO_PROXY_PORT="+port, "HTTPS_PROXY="+proxy.URL,
		"https_proxy="+proxy.URL, "NO_PROXY=", "no_proxy=")
	output, err := child.CombinedOutput()
	require.NoError(t, err, "proxy subprocess: %s", output)
	assert.True(t, contacted.Load())
}

// A TCP port selected by the OS may already be occupied on UDP.
func fullAutoListeners(t *testing.T, handler http.HandlerFunc) (*httptest.Server, net.PacketConn) {
	t.Helper()
	for attempt := 0; ; attempt++ {
		server := httptest.NewUnstartedServer(handler)
		udp, err := (&net.ListenConfig{}).ListenPacket(t.Context(), "udp", server.Listener.Addr().String())
		if err != nil {
			server.Close()
			if retryFullAutoBind(runtime.GOOS, attempt, err) {
				continue
			}
			t.Fatalf("listen for QUIC on TCP port: %v", err)
		}
		t.Cleanup(server.Close)
		t.Cleanup(func() { assert.NoError(t, udp.Close()) })
		return server, udp
	}
}

func retryFullAutoBind(goos string, attempt int, err error) bool {
	if attempt >= 4 {
		return false
	}
	if goos == "windows" {
		// Winsock can report an exclusive UDP bind as access denied even
		// though the same port was available for TCP.
		const (
			wsaAccessDenied syscall.Errno = 10013
			wsaAddrInUse    syscall.Errno = 10048
		)
		return errors.Is(err, wsaAccessDenied) || errors.Is(err, wsaAddrInUse)
	}
	return errors.Is(err, syscall.EADDRINUSE)
}

func TestFullAutoBindRetry(t *testing.T) {
	t.Parallel()
	denied := &net.OpError{Op: "listen", Net: "udp", Err: os.NewSyscallError("bind", syscall.Errno(10013))}
	assert.True(t, retryFullAutoBind("windows", 0, denied))
	assert.False(t, retryFullAutoBind("windows", 4, denied))
	assert.False(t, retryFullAutoBind("linux", 0, denied))
	assert.True(t, retryFullAutoBind("windows", 0, syscall.Errno(10048)))
	assert.True(t, retryFullAutoBind("linux", 0, syscall.EADDRINUSE))
	assert.False(t, retryFullAutoBind("windows", 0, context.Canceled))
}
