package crpc_test

import (
	"context"
	"crypto/tls"
	"encoding/pem"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/quic-go/quic-go/http3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sosheskaz/swys/cmd"
	"github.com/sosheskaz/swys/cmd/internal/testcmd"
)

func TestCRPCConfiguredHTTPMode(t *testing.T) {
	t.Parallel()
	server := echoServer(t, true, true)
	config := filepath.Join(t.TempDir(), "config.toml")
	require.NoError(t, os.WriteFile(config, []byte("network.http='2'\ncrpc.http='1.1'\ncrpc.quic-initial-packet-size=1199"), 0o600))
	args := []string{"--config", config, "crpc", server.URL + echoMethod, "--insecure-no-verify", "-d", "{}", "-v"}
	_, diagnostics, err := run(t, nil, args...)
	require.NoError(t, err)
	assert.Contains(t, diagnostics, "Connect transport: HTTP/1.1")
	_, diagnostics, err = run(t, nil, append(args, "--http", "2")...)
	require.NoError(t, err)
	assert.Contains(t, diagnostics, "Connect transport: HTTP/2.0")
}

func TestCRPCCleartextFullAutoIgnoresSavedPacketSize(t *testing.T) { //nolint:paralleltest // Completion reads process-wide configuration.
	handler, calls := elizaHandler(t)
	server := startSchemaServer(t, handler)
	complete := configuredHTTPCompletion(t, "crpc.http='fullauto'\ncrpc.quic-initial-packet-size=1199")
	args := []string{"--config", os.Getenv("SWYS_CONFIG"), "crpc", server.URL, "--list"}
	out, _, err := run(t, nil, args...)
	if assert.NoError(t, err) {
		assert.Contains(t, out, elizaService)
	}
	assert.Contains(t, complete(server.URL, elizaService+"/"), elizaService+"/Say")
	_, _, err = run(t, &unexpectedInput{t: t}, append(args, "--quic-initial-packet-size", "1252")...)
	require.ErrorContains(t, err, "--quic-initial-packet-size")
	assert.Equal(t, ":4\n", complete(server.URL, "--quic-initial-packet-size", "1252", elizaService+"/"))
	assert.Zero(t, calls.Load(), "schema discovery invoked an application method")
}

func TestCRPCProxiedFullAutoIgnoresSavedPacketSize(t *testing.T) {
	// net/http caches the proxy environment, so use a fresh process.
	if os.Getenv("SWYS_CRPC_PROXY_CHILD") == "1" {
		complete := configuredHTTPCompletion(t, "crpc.http='fullauto'\ncrpc.quic-initial-packet-size=1199")
		args := []string{"--config", os.Getenv("SWYS_CONFIG"), "crpc", "https://invoke.test" + echoMethod, "-d", "{}"}
		_, _, err := run(t, nil, args...)
		require.ErrorContains(t, err, "Forbidden")
		assert.Equal(t, ":4\n", complete("https://complete.test", elizaService+"/"))
		args[3] = "https://reject.test" + echoMethod
		_, _, err = run(t, &unexpectedInput{t: t}, append(args, "--quic-initial-packet-size", "1252")...)
		require.ErrorContains(t, err, "--quic-initial-packet-size")
		assert.Equal(t, ":4\n", complete("https://reject.test", "--quic-initial-packet-size", "1252", elizaService+"/"))
		return
	}
	t.Parallel()
	var invoked, completed atomic.Bool
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, http.MethodConnect, r.Method)
		switch r.Host {
		case "invoke.test:443":
			invoked.Store(true)
		case "complete.test:443":
			completed.Store(true)
		default:
			t.Errorf("unexpected proxy request for %q", r.Host)
		}
		w.WriteHeader(http.StatusForbidden)
	}))
	t.Cleanup(proxy.Close)
	child := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^"+t.Name()+"$")
	child.Env = append(os.Environ(), "SWYS_CRPC_PROXY_CHILD=1", "HTTPS_PROXY="+proxy.URL,
		"https_proxy="+proxy.URL, "NO_PROXY=", "no_proxy=")
	output, err := child.CombinedOutput()
	require.NoError(t, err, "client subprocess: %s", output)
	assert.True(t, invoked.Load(), "invocation did not reach the proxy")
	assert.True(t, completed.Load(), "completion did not reach the proxy")
}

func TestCRPCRejectsIncompatibleHTTPBeforeContact(t *testing.T) {
	t.Parallel()
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { requests.Add(1) }))
	t.Cleanup(server.Close)
	protoset := writeProtoset(t, elizaSchemaSet())
	for _, test := range []struct {
		name string
		args []string
	}{
		{"invalid mode", []string{server.URL, "--http", "4"}},
		{"cleartext HTTP/3", []string{server.URL + echoMethod, "--http", "3"}},
		{"reflection", []string{server.URL, "--http", "1.1"}},
		{"reflected unary", []string{server.URL + echoMethod, "--reflect", "--http", "1.1"}},
		{"explicit bidi", []string{server.URL + echoMethod, "--stream", "bidi", "--http", "1.1"}},
		{"inferred bidi", []string{server.URL, elizaService + "/Converse", "--protoset", protoset, "--http", "1.1"}},
		{"TCP packet size", []string{server.URL, "--http", "2", "--quic-initial-packet-size", "1252"}},
		{"cleartext fullauto packet size", []string{server.URL, "--http", "fullauto", "--quic-initial-packet-size", "1252"}},
		{"offline packet size", []string{"--protoset", protoset, "--quic-initial-packet-size", "1252"}},
		{"offline hint", []string{"--protoset", protoset, "--http3-dns-hint"}},
		{"offline discovery", []string{"--protoset", protoset, "--http", "2"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			_, _, err := run(t, &unexpectedInput{t: t}, append([]string{"crpc"}, test.args...)...)
			require.ErrorIs(t, err, errInvalidCRPCFlags)
			require.ErrorContains(t, err, "--http")
			assert.Zero(t, requests.Load())
		})
	}
}

func TestCRPCHTTP3Streaming(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"server", "client"} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			url, ca := serveHTTP3(t, streamingHandler(t, mode, "HTTP/3.0"))
			input := `{"text":"one"}`
			if mode == "client" {
				input += "\n" + `{"text":"two"}`
			}
			output, _, err := run(t, strings.NewReader(input), "crpc", url+echoMethod, "--ca", ca, "--http", "3", "--stream", mode)
			require.NoError(t, err)
			if mode == "client" {
				assert.JSONEq(t, `{"count":2}`, output)
			} else {
				assertJSONLines(t, []string{input, input}, output)
			}
		})
	}
}

func TestCRPCFullAutoReflectsAndInvokesOnce(t *testing.T) {
	t.Parallel()
	handler, calls := schemaHandler(t, schemaSet(false), "/rpc/tenant")
	url, ca := serveHTTP3(t, handler)
	out, diagnostics, err := run(t, nil, "crpc", url+"/rpc%2Ftenant"+echoMethod,
		"--ca", ca, "--http", "fullauto", "--reflect", "-d", `{"text":"hello"}`, "-v")
	require.NoError(t, err)
	assert.JSONEq(t, `{"text":"hello"}`, out)
	assert.EqualValues(t, 1, calls.Load())
	assert.Contains(t, diagnostics, "Connect reflection transport: HTTP/3.0")
	assert.Contains(t, diagnostics, "Connect transport: HTTP/3.0")
}

func TestCRPCFullAutoWithSilentUDP(t *testing.T) {
	t.Parallel()
	handler, calls := elizaHandler(t)
	server := httptest.NewUnstartedServer(handler)
	require.NoError(t, server.Listener.Close())
	tcp, udp := testcmd.ListenLocalTCPAndUDP(t)
	t.Cleanup(func() { assert.NoError(t, udp.Close()) })
	server.Listener = tcp
	server.EnableHTTP2 = true
	server.StartTLS()
	t.Cleanup(server.Close)

	output, diagnostics, err := run(t, nil, "crpc", server.URL, elizaService+"/Say",
		"--http", "fullauto", "--insecure-no-verify", "--reflect", "-d", `{"sentence":"hello"}`, "-v")
	require.NoError(t, err)
	assert.JSONEq(t, `{"sentence":"You said: hello"}`, output)
	assert.EqualValues(t, 1, calls.Load())
	assert.Contains(t, diagnostics, "Connect reflection transport: HTTP/2.0")
	assert.Contains(t, diagnostics, "Connect transport: HTTP/2.0")
	assert.NotContains(t, diagnostics, "no QUIC response")
}

func TestCRPCCompletionUsesConfiguredHTTP(t *testing.T) {
	handler, calls := elizaHandler(t)
	url, ca := serveHTTP3(t, handler)
	complete := configuredHTTPCompletion(t, "network.http='3'\ncrpc.timeout='unrelated invalid value'")
	methods := func(args ...string) string { return complete(append(args, elizaService+"/")...) }
	assert.Contains(t, methods(url, "--ca", ca), elizaService+"/Say")
	t.Setenv("SWYS_NETWORK_QUIC_INITIAL_PACKET_SIZE", "1199")
	assert.NotContains(t, methods(url, "--ca", ca), elizaService+"/Say")
	assert.Contains(t, methods(url, "--ca", ca, "--quic-initial-packet-size", "1252"), elizaService+"/Say")
	t.Setenv("SWYS_CRPC_QUIC_INITIAL_PACKET_SIZE", "1252")
	// Completion never consumes the hint preference.
	t.Setenv("SWYS_NETWORK_HTTP", "fullauto")
	t.Setenv("SWYS_CRPC_HTTP3_DNS_HINT", "invalid")
	assert.Contains(t, methods(url, "--ca", ca, "--http3-dns-hint"), elizaService+"/Say")
	t.Setenv("SWYS_CRPC_HTTP", "1.1")
	assert.NotContains(t, methods(url, "--ca", ca), elizaService+"/Say")
	assert.Contains(t, methods(url, "--ca", ca, "--http", "3"), elizaService+"/Say")
	t.Setenv("SWYS_CRPC_HTTP", "invalid")
	plain := startSchemaServer(t, handler)
	assert.NotContains(t, methods(plain.URL), elizaService+"/Say")
	assert.Contains(t, methods(plain.URL, "--no-config"), elizaService+"/Say")
	assert.Zero(t, calls.Load(), "completion invoked an application method")
}

func TestCRPCCompletionFiltersConfiguredHTTP(t *testing.T) {
	const base = "http://127.0.0.1:1"
	complete := configuredHTTPCompletion(t, "crpc.http='1.1'")
	modes := complete(base+echoMethod, "-d", "{}", "--stream", "")
	assert.Contains(t, modes, "unary\t")
	assert.NotContains(t, modes, "bidi\t")
	assert.Contains(t, complete(base+echoMethod, "--http", "2", "--stream", ""), "bidi\t")

	protoset := writeProtoset(t, elizaSchemaSet())
	methods := complete(base, "--protoset", protoset, elizaService+"/")
	assert.Contains(t, methods, elizaService+"/Say")
	assert.NotContains(t, methods, elizaService+"/Converse")
	assert.Equal(t, ":4\n", complete(base, elizaService+"/Converse", "--protoset", protoset, "-d", ""))

	t.Setenv("SWYS_NETWORK_HTTP", "3")
	assert.Equal(t, ":4\n", complete(base+echoMethod, "-d", "{}", "--stream", ""))
	assert.Equal(t, ":4\n", complete(base+echoMethod, "-d", "{}", "--format", ""))
	t.Setenv("SWYS_CRPC_QUIC_INITIAL_PACKET_SIZE", "invalid")
	assert.Contains(t, complete("https://127.0.0.1:1", "--protoset", protoset, elizaService+"/"), elizaService+"/Say")
	t.Setenv("SWYS_NETWORK_HTTP", "invalid")
	assert.Contains(t, complete("--protoset", protoset, "--template", elizaService+"/"), elizaService+"/Converse")
}

func configuredHTTPCompletion(t *testing.T, contents string) func(...string) string {
	t.Helper()
	config := filepath.Join(t.TempDir(), "config.toml")
	require.NoError(t, os.WriteFile(config, []byte(contents), 0o600))
	for _, name := range []string{"SWYS_CRPC_HTTP", "SWYS_NETWORK_HTTP", "SWYS_NETWORK_QUIC_INITIAL_PACKET_SIZE", "SWYS_CRPC_QUIC_INITIAL_PACKET_SIZE"} {
		t.Setenv(name, "")
		require.NoError(t, os.Unsetenv(name))
	}
	t.Setenv("SWYS_CONFIG", config)
	return func(args ...string) string {
		t.Helper()
		root := cmd.NewCommandWithCompletions()
		root.SetContext(t.Context())
		args = append([]string{"__complete", "crpc"}, args...)
		out, _, err := testcmd.RunStreams(t, root, &unexpectedInput{t: t}, args...)
		require.NoError(t, err)
		return string(out)
	}
}

func TestCRPCResponseWaitBoundsEarlyHTTP3Rejection(t *testing.T) {
	t.Parallel()
	url, ca := serveHTTP3(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		assert.NoError(t, http.NewResponseController(w).Flush())
		<-r.Context().Done()
	}))
	// Exceed QUIC's initial flow control window before the server reads.
	input := `{"text":"` + strings.Repeat("x", 2<<20) + `"}`
	output, _, err := run(t, strings.NewReader(input), "crpc", url+echoMethod, "--http", "3",
		"--ca", ca, "--wait", "100ms", "--timeout", "4s")
	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.ErrorContains(t, err, "response drain timed out")
	assert.Empty(t, output)
}

func serveHTTP3(t *testing.T, handler http.Handler) (string, string) {
	t.Helper()
	identity := httptest.NewTLSServer(http.NotFoundHandler())
	identity.Close()
	ca := filepath.Join(t.TempDir(), "ca.pem")
	leaf := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: identity.Certificate().Raw})
	require.NoError(t, os.WriteFile(ca, leaf, 0o600))
	server := &http3.Server{Handler: handler, TLSConfig: identity.TLS.Clone()}
	socket, err := (&net.ListenConfig{}).ListenPacket(t.Context(), "udp4", "127.0.0.1:0")
	require.NoError(t, err)
	done := make(chan error, 1)
	go func() { done <- server.Serve(socket) }()
	t.Cleanup(func() {
		assert.NoError(t, server.Close())
		assert.NoError(t, socket.Close())
		assert.ErrorIs(t, <-done, http.ErrServerClosed)
	})
	return "https://" + socket.LocalAddr().String(), ca
}

func TestCRPCFullAutoReflectionExcludesHTTP11(t *testing.T) {
	t.Parallel()
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("sent reflection over HTTP/1.1")
	}))
	// No ALPN would permit HTTP/1.1 on a regular call. Reflection must
	// reject this handshake even when the other candidate fails.
	offered := make(chan []string, 1)
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS12, NextProtos: []string{}, GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		select {
		case offered <- hello.SupportedProtos:
		default:
		}
		return nil, nil //nolint:nilnil // Use the server’s original TLS configuration.
	}}
	server.StartTLS()
	t.Cleanup(server.Close)
	_, _, err := run(t, nil, "crpc", server.URL, "--http", "fullauto", "--insecure-no-verify", "--connect-timeout", "1s")
	require.Error(t, err)
	select {
	case protocols := <-offered:
		require.Equal(t, []string{"h2"}, protocols)
	default:
		t.Fatal("missing TCP handshake")
	}
}
