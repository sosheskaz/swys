package dns_test

import (
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/quic-go/quic-go/http3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDNSHTTPRequiresHTTPS(t *testing.T) {
	t.Parallel()

	for _, args := range [][]string{
		{"127.0.0.1", "--http", "auto"},
		{"127.0.0.1", "--http3-dns-hint"},
		{"@tls://127.0.0.1:9", "example.test", "--http", "3"},
		{"@quic://127.0.0.1:9", "example.test", "--http", "3"},
		{"@https://127.0.0.1:9", "example.test", "--http", "invalid"},
	} {
		output := writeExistingDNSOutput(t)
		_, _, err := executeRootStreams(t, append([]string{"dns", "-o", output}, args...)...)
		require.ErrorIs(t, err, errInvalidDNSOptions)
		assertExistingDNSOutput(t, output)
	}
}

func TestDNSQUICPacketSizeRequiresApplicableResolver(t *testing.T) {
	t.Parallel()

	for _, args := range [][]string{
		{"::1", "AAAA"},
		{"@udp://127.0.0.1:9", "@tls://127.0.0.1:9", "example.test"},
		{"@https://127.0.0.1:9", "example.test", "--http", "2", "--ca", "missing.pem"},
	} {
		output := writeExistingDNSOutput(t)
		_, _, err := executeRootStreams(t, append([]string{"dns", "-o", output, "--quic-initial-packet-size", "1252"}, args...)...)
		require.ErrorIs(t, err, errInvalidDNSOptions)
		require.ErrorContains(t, err, "--quic-initial-packet-size")
		assertExistingDNSOutput(t, output)
	}
}

func TestDNSHTTPDefaultsOnlyApplyToHTTPS(t *testing.T) {
	t.Parallel()

	config := filepath.Join(t.TempDir(), "config.toml")
	require.NoError(t, os.WriteFile(config, []byte("[network]\nhttp = 'invalid'\nquic-initial-packet-size = 1199\n"), 0o600))
	stdout, _, err := executeRootStreams(t, "--config", config, "dns", "::1", "AAAA", "--select", "values")
	require.NoError(t, err)
	assert.Equal(t, "::1\n", stdout)
}

func TestDNSHTTPVersionIgnoresMisleadingStatusLine(t *testing.T) {
	t.Parallel()
	identity := newEncryptedDNSTestIdentity(t, []string{"localhost"}, nil)
	server := startDoHTestServer(t, identity, false, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "HTTP/1.1", r.Proto)
		question, err := readDoHTestRequest(r)
		if !assert.NoError(t, err) {
			return
		}
		wire, err := packDNSFixture(standardDNSReply(question))
		if !assert.NoError(t, err) {
			return
		}
		conn, buf, err := http.NewResponseController(w).Hijack()
		if !assert.NoError(t, err) {
			return
		}
		defer func() { assert.NoError(t, conn.Close()) }()
		// A valid DNS answer with a status line that falsely claims QUIC.
		_, err = fmt.Fprintf(buf, "HTTP/3.0 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: %d\r\n\r\n", len(wire))
		assert.NoError(t, err)
		_, err = buf.Write(wire)
		assert.NoError(t, err)
		assert.NoError(t, buf.Flush())
	}))
	config := filepath.Join(t.TempDir(), "config.toml")
	require.NoError(t, os.WriteFile(config, []byte("[dns]\nquic-initial-packet-size = 1453\n"), 0o600))
	for _, mode := range []string{"auto", "1.1"} {
		stdout, _, err := executeRootStreams(t, "--config", config, "dns", server.endpoint("localhost", ""), "example.test",
			"--ca", identity.caCertPath, "--http", mode, "--format", "json")
		require.NoError(t, err)
		var report struct {
			Results []struct {
				HTTPVersion string `json:"http_version"`
			} `json:"results"`
		}
		require.NoError(t, json.Unmarshal([]byte(stdout), &report))
		require.Len(t, report.Results, 1)
		assert.Equal(t, "HTTP/1.1", report.Results[0].HTTPVersion, mode)
	}
}

func TestDNSFullAutoMixedTransports(t *testing.T) {
	t.Parallel()

	identity := newEncryptedDNSTestIdentity(t, []string{"localhost"}, nil)
	https := startDoH3TestServer(t, &identity)
	doq := startDoQTestServer(t, &identity, true, standardDoQReply)
	dot, requests := startDoTTestServer(t, identity, false, standardDNSReply)
	config := filepath.Join(t.TempDir(), "config.toml")
	require.NoError(t, os.WriteFile(config, []byte("[network]\nhttp = 'fullauto'\n"), 0o600))
	stdout, _, err := executeRootStreams(t, "--config", config,
		"dns", dot, "example.test", https, doq, "--format", "json", "--ca", identity.caCertPath,
		"--quic-initial-packet-size", "1252", "--servername", "localhost",
		"--cert", identity.clientCertPath, "--key", identity.clientKeyPath,
	)
	require.NoError(t, err)
	require.NoError(t, (<-requests).err)
	var document struct {
		Results []map[string]any `json:"results"`
	}
	require.NoError(t, json.Unmarshal([]byte(stdout), &document))
	require.Len(t, document.Results, 3)
	assert.Equal(t, "tls", document.Results[0]["transport"])
	assert.Equal(t, "https", document.Results[1]["transport"])
	assert.NotContains(t, document.Results[0], "http_version")
	assert.Equal(t, "HTTP/3.0", document.Results[1]["http_version"])
	assert.Equal(t, "quic", document.Results[2]["transport"])
	assert.Contains(t, document.Results[2], "id")
	assert.Zero(t, document.Results[2]["id"])
	assert.NotContains(t, document.Results[2], "http_version")
}

func TestDNSHTTP2RequiredKeepsSuccessfulAnswers(t *testing.T) {
	t.Parallel()

	identity := newEncryptedDNSTestIdentity(t, []string{"localhost"}, nil)
	server := startDoHTestServer(t, identity, false, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("sent a DNS query over HTTP/1.1 despite --http 2")
	}))
	dot, requests := startDoTTestServer(t, identity, false, standardDNSReply)
	stdout, _, err := executeRootStreams(t,
		"dns", server.endpoint("localhost", ""), "example.test", dot, "--http", "2",
		"--ca", identity.caCertPath, "--select", "values",
	)
	require.ErrorContains(t, err, "localhost:"+server.port()+" (https)")
	require.Equal(t, "192.0.2.44\n", stdout)
	require.NoError(t, (<-requests).err)
}

func startDoH3TestServer(t *testing.T, identity *encryptedDNSTestIdentity) string {
	t.Helper()

	socket, err := (&net.ListenConfig{}).ListenPacket(t.Context(), "udp", "127.0.0.1:0")
	require.NoError(t, err)
	server := &http3.Server{
		TLSConfig: &tls.Config{
			MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{identity.serverCert},
			ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: identity.clientRoots,
		},
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			assert.Equal(t, 3, r.ProtoMajor)
			assert.Equal(t, "h3", r.TLS.NegotiatedProtocol)
			assert.Equal(t, "/lookup?profile=example", r.URL.RequestURI())
			message, readErr := readDoHTestRequest(r)
			if readErr != nil {
				http.Error(w, readErr.Error(), http.StatusBadRequest)
				return
			}
			writeDoHTestResponse(t, w, standardDNSReply(message))
		}),
	}
	done := make(chan error, 1)
	go func() { done <- server.Serve(socket) }()
	t.Cleanup(func() {
		assert.NoError(t, server.Close())
		assert.NoError(t, socket.Close())
		assert.ErrorIs(t, <-done, http.ErrServerClosed)
	})
	_, port, err := net.SplitHostPort(socket.LocalAddr().String())
	require.NoError(t, err)
	return "@https://" + net.JoinHostPort("localhost", port) + "/lookup?profile=example"
}
