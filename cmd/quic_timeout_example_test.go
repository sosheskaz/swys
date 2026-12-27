package cmd

import (
	"context"
	"crypto/tls"
	"net"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sosheskaz/swys/cmd/internal/testcmd"
)

func TestExampleQUICHandshakeTimeout(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		name string
		args []string
	}{
		{"certificate", []string{"cert", "connect", "--quic", "HOST", "-c", "500ms"}},
		{"stream", []string{"net", "connect", "--quic", "HOST", "-c", "500ms"}},
		{"HTTP request deadline", []string{"http", "https://HOST", "--http", "3", "--timeout", "500ms", "--trace"}},
		{"HTTP fullauto", []string{"http", "https://HOST", "--http", "fullauto", "-c", "500ms"}},
		{"Connect unary", []string{"crpc", "https://HOST/example.v1.EchoService/Echo", "--http", "3", "-d", "{}", "--timeout", "500ms"}},
		{"Connect setup", []string{"crpc", "https://HOST/example.v1.EchoService/Echo", "--http", "3", "-d", "{}", "-c", "500ms"}},
		{"Connect stream", []string{"crpc", "https://HOST/example.v1.EchoService/Echo", "--http", "3", "--stream", "bidi", "-d", "{}", "-c", "500ms"}},
		{"Connect reflection", []string{"crpc", "https://HOST", "--http", "3", "--reflection-timeout", "500ms"}},
		{"Connect fullauto", []string{"crpc", "https://HOST/example.v1.EchoService/Echo", "--http", "fullauto", "-d", "{}", "-c", "500ms"}},
		{"DoQ", []string{"dns", "@quic://HOST", "example.test", "--timeout", "500ms"}},
		{"DoH3", []string{"dns", "@https://HOST/dns-query", "example.test", "--http", "3", "--timeout", "500ms"}},
	} {
		for _, response := range []string{"silent", "retry"} {
			t.Run(test.name+"/"+response, func(t *testing.T) {
				t.Parallel()
				address := stalledQUICEndpoint(t, response == "retry")
				args := make([]string, len(test.args))
				for i, arg := range test.args {
					args[i] = strings.ReplaceAll(arg, "HOST", address)
				}
				stdout, diagnostics, err := executeRootStreamsWithInput(t, strings.NewReader(""), args...)
				require.ErrorIs(t, err, context.DeadlineExceeded)
				assert.Empty(t, stdout)
				want := "no QUIC response from " + address
				if response == "retry" {
					want = "received QUIC traffic from " + address
					assert.Contains(t, err.Error(), "handshake did not complete")
				}
				assert.Contains(t, err.Error(), want)
				if slices.Contains(args, "--trace") {
					assert.Contains(t, diagnostics, "udp "+address)
					assert.Contains(t, diagnostics, "error="+want)
					assert.Regexp(t, `(?m)^\s*handshake\s+\S+`, diagnostics)
				}
			})
		}
	}
}

func TestQUICReflectionCompletionStaysQuiet(t *testing.T) {
	t.Parallel()
	address := stalledQUICEndpoint(t, true)
	output, diagnostics, err := executeRootStreams(t, "__complete", "crpc", "https://"+address,
		"--http", "3", "--reflection-timeout", "500ms", "example.v1.EchoService/E")
	require.NoError(t, err)
	assert.Equal(t, ":4\n", output)
	assert.NotContains(t, diagnostics, "QUIC")
	assert.NotContains(t, diagnostics, "deadline")
}

func stalledQUICEndpoint(t *testing.T, retry bool) string {
	t.Helper()
	// Keep the TCP handshake from winning a fullauto race.
	tcp, udp := testcmd.ListenLocalTCPAndUDP(t)
	t.Cleanup(func() { assert.NoError(t, tcp.Close()) })
	t.Cleanup(func() { assert.NoError(t, udp.Close()) })
	if !retry {
		t.Cleanup(func() {
			require.NoError(t, udp.SetReadDeadline(time.Now().Add(time.Second)))
			_, _, err := udp.ReadFrom(make([]byte, 1500))
			assert.NoError(t, err, "expected a QUIC Initial")
		})
		return udp.LocalAddr().String()
	}

	// Require a Retry token, then stall before the server starts TLS.
	var verified atomic.Bool
	transport := &quic.Transport{Conn: udp, VerifySourceAddress: func(net.Addr) bool { return true }}
	t.Cleanup(func() { assert.NoError(t, transport.Close()) })
	listener, err := transport.Listen(&tls.Config{MinVersion: tls.VersionTLS13}, &quic.Config{
		GetConfigForClient: func(info *quic.ClientInfo) (*quic.Config, error) {
			verified.Store(info.AddrVerified)
			<-t.Context().Done()
			return nil, context.Canceled
		},
	})
	require.NoError(t, err)
	t.Cleanup(func() {
		assert.NoError(t, listener.Close())
		assert.True(t, verified.Load(), "client did not return the Retry token")
	})
	return udp.LocalAddr().String()
}
