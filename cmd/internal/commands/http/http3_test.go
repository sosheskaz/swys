package http_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestHTTPAutoIgnoresHTTP3Advertisement(t *testing.T) {
	t.Parallel()

	quicAddress, _ := startHTTP3Server(t, func(http.ResponseWriter, *http.Request) {
		t.Error("auto unexpectedly sent a QUIC request")
	})
	_, port, err := net.SplitHostPort(quicAddress)
	require.NoError(t, err)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			w.Header().Set("Alt-Svc", `h3=":`+port+`"`)
			http.Redirect(w, r, "/next", http.StatusFound)
			return
		}
		writeHTTPTestString(t, w, r.Proto)
	}))
	t.Cleanup(server.Close)

	stdout, trace, err := executeRootStreams(t, "http", server.URL, "--insecure-no-verify", "--trace")
	require.NoError(t, err)
	assert.Equal(t, "HTTP/1.1", stdout)
	assert.NotContains(t, trace, "udp")
}

func TestHTTP3ProcessStderr(t *testing.T) {
	t.Parallel()

	// quic-go logs buffer warnings once per process, outside Cobra's streams.
	// Keep the server in the parent so the client initializes QUIC first.
	if address := os.Getenv("SWYS_HTTP3_TEST_SERVER"); address != "" {
		body, stderr, err := executeRootStreams(t, "rest", address, "--http", "3", "--insecure-no-verify", "--timeout", "10s")
		require.NoError(t, err)
		require.Equal(t, "HTTP/3.0", body)
		require.Empty(t, stderr)

		// On hosts with large buffers, exercise the same warning path by
		// hiding the buffer setters on a second socket. Close initializes it.
		socket, err := (&net.ListenConfig{}).ListenPacket(t.Context(), "udp", "127.0.0.1:0")
		require.NoError(t, err)
		t.Cleanup(func() { assert.NoError(t, socket.Close()) })
		transport := &quic.Transport{Conn: struct{ net.PacketConn }{socket}}
		require.NoError(t, transport.Close())
		return
	}

	address, _ := startHTTP3Server(t, func(w http.ResponseWriter, r *http.Request) {
		writeHTTPTestString(t, w, r.Proto)
	})
	const setting = "QUIC_GO_DISABLE_RECEIVE_BUFFER_WARNING"
	for _, explicit := range []bool{false, true} {
		child := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^"+t.Name()+"$")
		child.Env = slices.DeleteFunc(os.Environ(), func(entry string) bool {
			name, _, _ := strings.Cut(entry, "=")
			return strings.EqualFold(name, setting) || strings.EqualFold(name, "QUIC_GO_LOG_LEVEL")
		})
		child.Env = append(child.Env, "SWYS_HTTP3_TEST_SERVER="+address)
		if explicit {
			child.Env = append(child.Env, setting+"=false")
		}
		var stderr bytes.Buffer
		child.Stderr = &stderr
		output, err := child.Output()
		require.NoError(t, err, "client: %s, stderr: %s", output, stderr.String())
		if explicit {
			assert.Contains(t, stderr.String(), "UDP-Buffer-Sizes")
		} else {
			assert.Empty(t, stderr.String())
		}
	}
}

func TestHTTP3WaitsForQuietResponse(t *testing.T) {
	t.Parallel()

	// quic-go accepts peer idle timeouts down to five seconds. Leave the
	// response silent beyond that limit so only transport keep-alives help.
	const idle = 5 * time.Second
	address, identity := startHTTP3ServerWithConfig(t, &quic.Config{MaxIdleTimeout: idle}, func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-time.After(idle + time.Second):
			writeHTTPTestString(t, w, "ready")
		case <-r.Context().Done():
		case <-t.Context().Done():
		}
	})
	body, _, err := executeRootStreams(t, "http", address, "--http", "3", "--timeout", "0",
		"--ca", identity.caCert, "--servername", "localhost")
	require.NoError(t, err)
	assert.Equal(t, "ready", body)
}

func TestHTTP3RejectsReservedMethods(t *testing.T) {
	t.Parallel()

	for _, method := range []string{"GET_0RTT", "HEAD_0RTT"} {
		_, _, err := executeRootStreams(t, "http", "localhost", "--http", "3", "-X", method)
		require.ErrorIs(t, err, errInvalidHTTPFlags, method)
	}
}

func TestHTTP3UploadAndRedirect(t *testing.T) {
	t.Parallel()

	const payload = "upload to replay"
	compressed := encodeHTTPGzipTestBody(t, []byte("received"))
	address, identity := startHTTP3Server(t, func(writer http.ResponseWriter, request *http.Request) {
		assert.Equal(t, http.MethodPost, request.Method)
		assert.Equal(t, 3, request.ProtoMajor)
		assert.Equal(t, "localhost", request.TLS.ServerName)
		assert.NotEmpty(t, request.TLS.VerifiedChains, "expected a verified client certificate")
		assert.Equal(t, "gzip", request.Header.Get("Accept-Encoding"))
		body, err := io.ReadAll(request.Body)
		assert.NoError(t, err)
		assert.Equal(t, payload, string(body))
		if request.URL.Path == "/start" {
			writer.Header().Set("Location", "/finish")
			writer.WriteHeader(http.StatusTemporaryRedirect)
			return
		}
		assert.Equal(t, "/finish", request.URL.Path)
		writer.Header().Set("X-Authority", request.Host)
		writer.Header().Set("Content-Encoding", "gzip")
		writeHTTPTestBytes(t, writer, compressed)
	})
	host, port, err := net.SplitHostPort(address)
	require.NoError(t, err)
	authority := net.JoinHostPort("127.0.0.2", port)
	stdout, stderr, err := executeRootStreams(t,
		"http", "https://"+authority+"/start", "--http", "3", "--data", payload,
		"--resolve", authority+":127.0.0.3,"+host, "--connect-timeout", "6s", "--servername", "localhost",
		"--ca", identity.caCert, "--cert", identity.clientCert, "--key", identity.clientKey,
		"--select", "response", "--format", "json", "--trace",
	)
	require.NoError(t, err, "trace: %s", stderr)
	envelope := decodeHTTPEnvelope(t, stdout)
	assert.Equal(t, "HTTP/3.0", envelope.Protocol)
	assert.Equal(t, "https://"+authority+"/finish", envelope.URL)
	assert.Equal(t, []string{authority}, envelope.Headers["X-Authority"])
	assert.Equal(t, base64.StdEncoding.EncodeToString([]byte("received")), envelope.Body)
	assert.True(t, envelope.Complete)
	assert.Empty(t, envelope.Trace)
	first := httpTraceLineContaining(stderr, net.JoinHostPort("127.0.0.3", port))
	require.NotEmpty(t, first)
	assert.NotContains(t, first, "selected")
	assert.Contains(t, httpTraceLineContaining(stderr, address), "selected")
	assert.Regexp(t, `(?m)^\s*network\s+udp[46]?$`, stderr)
	assert.Regexp(t, `(?m)^\s*alpn\s+h3$`, stderr)
	assert.Regexp(t, `(?m)^\s*verified\s+true$`, stderr)
	assert.Contains(t, stderr, "http trace 2:")
}

func TestHTTP3VerifiesOriginBeforeSending(t *testing.T) {
	t.Parallel()

	var requests atomic.Int32
	address, identity := startHTTP3Server(t, func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		writeHTTPTestString(t, w, "ok")
	})
	_, _, err := executeRootStreams(t,
		"http", address, "--http", "3", "--ca", identity.caCert, "--servername", "wrong.test",
	)
	require.Error(t, err)
	assert.Zero(t, requests.Load())

	body, trace, err := executeRootStreams(t,
		"http", address, "--http", "3", "--insecure-no-verify", "--servername", "wrong.test", "--trace",
	)
	require.NoError(t, err)
	assert.Equal(t, "ok", body)
	assert.Regexp(t, `(?m)^\s*verified\s+false \(verify TLS peer: .+\)$`, trace)
}

func TestHTTP3RejectsCleartextBeforeIO(t *testing.T) {
	t.Parallel()

	output := filepath.Join(t.TempDir(), "response")
	require.NoError(t, os.WriteFile(output, []byte("preserve"), 0o600))
	input := &countingReader{source: strings.NewReader("upload")}
	_, _, err := executeHTTPStreamsWithInput(t, input,
		"http", "http://127.0.0.1:1", "--http", "3", "--input", "-", "--output", output,
	)
	require.ErrorIs(t, err, errInvalidHTTPFlags)
	assert.Zero(t, input.reads.Load())
	contents, err := os.ReadFile(output)
	require.NoError(t, err)
	assert.Equal(t, "preserve", string(contents))
}

func TestHTTP3RejectsCleartextRedirect(t *testing.T) {
	t.Parallel()

	var contacted atomic.Bool
	target := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		contacted.Store(true)
	}))
	t.Cleanup(target.Close)
	address, identity := startHTTP3Server(t, func(writer http.ResponseWriter, _ *http.Request) {
		writer.Header().Set("Location", target.URL)
		writer.WriteHeader(http.StatusFound)
		writeHTTPTestString(t, writer, "stay encrypted")
	})
	stdout, _, err := executeRootStreams(t,
		"http", address, "--http", "3", "--ca", identity.caCert, "--servername", "localhost",
	)
	require.Error(t, err)
	assert.Equal(t, "stay encrypted", stdout)
	assert.False(t, contacted.Load())
}

func TestHTTP3RejectsProxiedRedirect(t *testing.T) {
	t.Parallel()

	runHTTPProxyTest(t, func() {
		address, identity := startHTTP3Server(t, func(writer http.ResponseWriter, request *http.Request) {
			_, port, err := net.SplitHostPort(request.Host)
			if err != nil {
				t.Errorf("split HTTP/3 authority: %v", err)
				return
			}
			writer.Header().Set("Location", "https://"+net.JoinHostPort("through-proxy.test", port))
			writer.WriteHeader(http.StatusFound)
			writeHTTPTestString(t, writer, "bypass allowed for first hop only")
		})
		host, port, err := net.SplitHostPort(address)
		require.NoError(t, err)
		start := net.JoinHostPort("no-proxy.test", port)
		next := net.JoinHostPort("through-proxy.test", port)
		_, _, err = executeRootStreams(t, "http", next, "--http", "3", "--resolve", next+":"+host)
		require.ErrorIs(t, err, errInvalidHTTPFlags)
		require.ErrorContains(t, err, "proxy")
		stdout, _, err := executeRootStreams(t,
			"http", start, "--http", "3", "--ca", identity.caCert, "--servername", "localhost",
			"--resolve", start+":"+host, "--resolve", next+":"+host,
		)
		require.ErrorContains(t, err, "proxy")
		assert.Equal(t, "bypass allowed for first hop only", stdout)
	})
}

func TestHTTP3ConnectTimeoutDoesNotFallBackToTCP(t *testing.T) {
	t.Parallel()

	// Hold the UDP port open without answering the QUIC handshake.
	udp, err := (&net.ListenConfig{}).ListenPacket(t.Context(), "udp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, udp.Close()) })
	address := udp.LocalAddr().String()
	stdout, stderr, err := executeRootStreams(t,
		"http", address, "--http", "3", "--connect-timeout", "250ms", "--trace",
	)
	require.ErrorIs(t, err, context.DeadlineExceeded)
	assert.Contains(t, err.Error(), "no QUIC response from "+address)
	assert.Contains(t, stderr, "no QUIC response from "+address)
	assert.Empty(t, stdout)
	assert.Contains(t, httpTraceLineContaining(stderr, address), "udp")
	assertIncompleteTLSHandshake(t, stderr)
	assert.NotContains(t, stderr, "tcp")
}

func stalledHTTP3Body(t *testing.T) (string, networkTestIdentity) {
	t.Helper()
	return startHTTP3Server(t, func(w http.ResponseWriter, r *http.Request) {
		writeHTTPTestString(t, w, "partial")
		assert.NoError(t, http.NewResponseController(w).Flush())
		select {
		case <-r.Context().Done():
		case <-t.Context().Done():
		}
	})
}

func TestHTTP3ResponseDeadlineAfterHandshake(t *testing.T) {
	t.Parallel()
	address, identity := stalledHTTP3Body(t)
	body, _, err := executeRootStreams(t, "http", address, "--http", "3", "--ca", identity.caCert,
		"--servername", "localhost", "--timeout", "2s")
	require.ErrorIs(t, err, context.DeadlineExceeded)
	assert.Equal(t, "partial", body)
	assert.NotContains(t, err.Error(), "QUIC handshake")
	assert.NotContains(t, err.Error(), "no QUIC response")
}

func TestHTTP3CancellationAfterResponseHeaders(t *testing.T) {
	t.Parallel()

	address, identity := stalledHTTP3Body(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	output := &cancelHTTP3Writer{cancel: cancel}
	root := newRootCmd()
	root.SetContext(ctx)
	root.SetOut(output)
	root.SetErr(io.Discard)
	root.SetArgs([]string{"http", address, "--http", "3", "--ca", identity.caCert, "--servername", "localhost", "--timeout", "5s"})
	err := executeCommand(root)
	require.Equal(t, "partial", string(output.body))
	require.ErrorIs(t, err, context.Canceled)
}

type cancelHTTP3Writer struct {
	cancel context.CancelFunc
	body   []byte
}

func (w *cancelHTTP3Writer) Write(data []byte) (int, error) {
	w.body = append(w.body, data...)
	w.cancel()
	return len(data), nil
}

func TestHTTP3CancellationReachesServer(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	stopped := make(chan struct{})
	address, identity := startHTTP3Server(t, func(_ http.ResponseWriter, request *http.Request) {
		cancel()
		select {
		case <-request.Context().Done():
			close(stopped)
		case <-t.Context().Done():
		}
	})
	root := newRootCmd()
	root.SetContext(ctx)
	root.SetIn(strings.NewReader(""))
	root.SetOut(io.Discard)
	root.SetErr(io.Discard)
	root.SetArgs([]string{"http", address, "--http", "3", "--ca", identity.caCert, "--servername", "localhost", "--timeout", "5s"})
	require.ErrorIs(t, executeCommand(root), context.Canceled)
	select {
	case <-stopped:
	case <-time.After(5 * time.Second):
		t.Fatal("QUIC server did not observe request cancellation")
	}
}

func startHTTP3Server(t *testing.T, handler http.HandlerFunc) (string, networkTestIdentity) {
	t.Helper()
	return startHTTP3ServerWithConfig(t, nil, handler)
}

func startHTTP3ServerWithConfig(t *testing.T, config *quic.Config, handler http.HandlerFunc) (string, networkTestIdentity) {
	t.Helper()
	identity := createNetworkTestIdentity(t)
	certificate, err := tls.LoadX509KeyPair(identity.serverCert, identity.serverKey)
	require.NoError(t, err)
	ca, err := os.ReadFile(identity.caCert)
	require.NoError(t, err)
	roots := x509.NewCertPool()
	require.True(t, roots.AppendCertsFromPEM(ca))
	server := &http3.Server{
		QUICConfig: config,
		Handler:    handler,
		TLSConfig: &tls.Config{
			MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{certificate},
			ClientAuth: tls.VerifyClientCertIfGiven, ClientCAs: roots,
		},
	}
	socket, err := (&net.ListenConfig{}).ListenPacket(t.Context(), "udp", "127.0.0.1:0")
	require.NoError(t, err)
	done := make(chan error, 1)
	go func() { done <- server.Serve(socket) }()
	t.Cleanup(func() {
		assert.NoError(t, server.Close())
		assert.NoError(t, socket.Close())
		assert.ErrorIs(t, <-done, http.ErrServerClosed)
	})
	return socket.LocalAddr().String(), identity
}
