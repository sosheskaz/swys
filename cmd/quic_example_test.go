package cmd_test

import (
	"bytes"
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"

	"github.com/sosheskaz/swys/cmd"
	"github.com/sosheskaz/swys/cmd/internal/cli/presentation"
	"github.com/sosheskaz/swys/cmd/internal/testcmd"
	"github.com/sosheskaz/swys/internal/quicclient"
)

func TestExampleQUICInitialPacketSize(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		args []string
		want int
	}{
		{"HTTP default", []string{"http", "--http", "3", "https://HOST"}, 1200},
		{"certificate default", []string{"cert", "connect", "--quic", "HOST"}, 1200},
		{"HTTP override", []string{"rest", "--http", "3", "--quic-initial-packet-size", "1252", "https://HOST"}, 1252},
		{"fullauto", []string{"http", "--http", "fullauto", "--quic-initial-packet-size", "1280", "https://HOST"}, 1280},
		{"DoQ", []string{"dns", "@quic://HOST", "example.test", "--quic-initial-packet-size", "1452"}, 1452},
		{"DoH", []string{"dns", "@https://HOST/dns-query", "example.test", "--http", "3", "--quic-initial-packet-size", "1252"}, 1252},
		{"raw stream", []string{"net", "connect", "--quic", "HOST", "--quic-initial-packet-size", "1252"}, 1252},
		{"reflection", []string{"crpc", "https://HOST", "--http", "3", "--quic-initial-packet-size", "1252"}, 1252},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			checkInitialDatagram(t, cmd.NewCommandWithoutConfig(), tc.want, tc.args...)
		})
	}
}

func checkInitialDatagram(t *testing.T, root *cobra.Command, want int, args ...string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	socket, err := (&net.ListenConfig{}).ListenPacket(ctx, "udp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { require.NoError(t, socket.Close()) }()
	for i, arg := range args {
		args[i] = strings.ReplaceAll(arg, "HOST", socket.LocalAddr().String())
	}
	require.NoError(t, socket.SetReadDeadline(time.Now().Add(5*time.Second)))
	root.SetContext(ctx)
	done := make(chan error, 1)
	go func() {
		_, _, runErr := testcmd.RunStreams(t, root, strings.NewReader(""), args...)
		if err := socket.SetReadDeadline(time.Now()); err != nil {
			t.Errorf("interrupt packet read: %v", err)
		}
		done <- runErr
	}()
	n, _, readErr := socket.ReadFrom(make([]byte, 65535))
	cancel()
	runErr := <-done
	require.NoError(t, readErr, "command %v returned %v", args, runErr)
	require.Equal(t, want, n, "first UDP payload in bytes")
}

func TestQUICPacketSizePrecedence(t *testing.T) {
	file := filepath.Join(t.TempDir(), "config.toml")
	require.NoError(t, os.WriteFile(file, []byte(`network.quic-initial-packet-size=1252
http.quic-initial-packet-size=1280
dns.http='3'
dns.quic-initial-packet-size=1300
`), 0o600))
	checkInitialDatagram(t, cmd.NewCommandWithoutConfig(), 1252, "--config", file, "cert", "connect", "--quic", "HOST")
	checkInitialDatagram(t, cmd.NewCommandWithoutConfig(), 1280, "--config", file, "rest", "--http", "3", "https://HOST")
	checkInitialDatagram(t, cmd.NewCommandWithoutConfig(), 1300, "--config", file, "dns", "@https://HOST/dns-query", "example.test")
	t.Setenv("SWYS_CONFIG", file)
	t.Setenv("SWYS_NETWORK_QUIC_INITIAL_PACKET_SIZE", "1290")
	t.Setenv("SWYS_HTTP_QUIC_INITIAL_PACKET_SIZE", "")
	require.NoError(t, os.Unsetenv("SWYS_HTTP_QUIC_INITIAL_PACKET_SIZE"))
	checkInitialDatagram(t, cmd.NewCommand(), 1290, "http", "--http", "3", "https://HOST")
	t.Setenv("SWYS_HTTP_QUIC_INITIAL_PACKET_SIZE", "1350")
	checkInitialDatagram(t, cmd.NewCommand(), 1350, "http", "--http", "3", "https://HOST")
	checkInitialDatagram(t, cmd.NewCommand(), 1200, "http", "--http", "3", "https://HOST", "--quic-initial-packet-size", "1200")
	checkInitialDatagram(t, cmd.NewCommand(), 1200, "--no-config", "http", "--http", "3", "https://HOST")
	t.Setenv("SWYS_CRPC_HTTP", "3")
	t.Setenv("SWYS_CRPC_QUIC_INITIAL_PACKET_SIZE", "1333")
	checkInitialDatagram(t, cmd.NewCommandWithCompletions(), 1333, "__complete", "connectrpc", "https://HOST", "example.v1.EchoService/")
}

func TestQUICPacketSizeConfiguration(t *testing.T) {
	t.Parallel()
	file := filepath.Join(t.TempDir(), "config.toml")
	run := func(args ...string) (string, error) {
		t.Helper()
		out, _, err := testcmd.RunStreams(t, cmd.NewCommandWithoutConfig(), nil, append([]string{"--config", file, "config"}, args...)...)
		return string(out), err
	}
	_, err := run("set", "network.quic-initial-packet-size", "1252")
	require.NoError(t, err)
	_, err = run("set", "net.connect.quic-initial-packet-size", "1280")
	require.NoError(t, err)
	_, err = run("set", "net.connect.wait", "3s")
	require.NoError(t, err)
	got, err := run("get", "net.connect.quic-initial-packet-size")
	require.NoError(t, err)
	require.Equal(t, "1280\n", got)
	got, err = run("list", "--overrides")
	require.NoError(t, err)
	require.Contains(t, got, "network.quic-initial-packet-size = 1252")
	require.Contains(t, got, "net.connect.wait = 3s")
	_, err = run("validate")
	require.NoError(t, err)
	_, err = run("set", "network.quic-initial-packet-size", "1199")
	require.ErrorContains(t, err, "1200")
	_, err = run("set", "net.listen.quic-initial-packet-size", "1252")
	require.ErrorContains(t, err, "unknown")
	require.NoError(t, os.WriteFile(file, []byte("http.quic-initial-packet-size=1453"), 0o600))
	_, err = run("validate")
	require.ErrorContains(t, err, "1452")
	server := httptest.NewServer(http.NotFoundHandler())
	defer server.Close()
	_, _, err = testcmd.RunStreams(t, cmd.NewCommandWithoutConfig(), nil, "--config", file, "http", server.URL, "--fail=false")
	require.NoError(t, err)
}

func TestQUICPacketSizeRejectedBeforeIO(t *testing.T) {
	t.Parallel()
	output := filepath.Join(t.TempDir(), "result")
	require.NoError(t, os.WriteFile(output, []byte("keep"), 0o600))
	check := func(value string, args ...string) {
		t.Helper()
		args = append(args, "--output", output, "--quic-initial-packet-size", value)
		_, _, err := testcmd.RunStreams(t, cmd.NewCommandWithoutConfig(), nil, args...)
		require.ErrorContains(t, err, "quic-initial-packet-size", "%v", args)
		data, err := os.ReadFile(output)
		require.NoError(t, err)
		require.Equal(t, "keep", string(data))
	}
	for _, value := range []string{"1199", "1453", "0", "-1", "12.5", "99999999999999999999"} {
		check(value, "http", "--http", "3", "https://127.0.0.1:1", "--auth-bearer-env", "SWYS_UNSET_PACKET_TEST")
	}
	check("1252", "net", "connect", "127.0.0.1:1")
	check("1252", "cert", "connect", "127.0.0.1:1")
	check("1252", "http", "https://127.0.0.1:1")
	check("1252", "net", "listen", "--quic", "127.0.0.1:0")
}

func TestQUICPacketHintEscapesPeerControls(t *testing.T) {
	t.Parallel()
	root := cmd.NewCommandWithoutConfig()
	root.SetContext(t.Context())
	var output bytes.Buffer
	root.SetErr(&output)
	peer := &quic.TransportError{Remote: true, ErrorCode: quic.InternalError, ErrorMessage: "Write failed: (Message too long)\n\x1b[31m"}
	require.NoError(t, presentation.WriteError(root, quicclient.HandshakeError(peer, 1280)))
	require.Contains(t, output.String(), `(Message too long)\n\x1b[31m`)
	require.Contains(t, output.String(), "--quic-initial-packet-size 1200")
	require.Equal(t, 1, strings.Count(output.String(), "\n"))
}
