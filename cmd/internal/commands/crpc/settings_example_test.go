package crpc_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestExampleCRPCConfiguredDiscovery(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "config.toml")
	require.NoError(t, os.WriteFile(path, []byte(`[crpc]
format = "jsonl"
timeout = "invalid during invocation"
http = "3"
quic-initial-packet-size = 1453
`), 0o600))
	protoset := writeProtoset(t, schemaSet(false))
	output, _, err := run(t, nil, "--config", path, "connectrpc", "--protoset", protoset)
	require.NoError(t, err)
	require.Equal(t, "example.v1.EchoService\n", output)

	output, _, err = run(t, nil, "--config", path, "crpc", "--protoset", protoset, "example.v1.EchoService", "--list", "--template=false")
	require.NoError(t, err)
	require.Equal(t, "Echo\n", output)
	_, _, err = run(t, nil, "--config", path, "crpc", "http://127.0.0.1:1"+echoMethod, "--http", "2", "--list=false")
	require.ErrorContains(t, err, "crpc.timeout")
}

func TestCRPCConfiguredJSONPreservesServerStreaming(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "config.toml")
	require.NoError(t, os.WriteFile(path, []byte("[crpc]\nformat = 'json'\n"), 0o600))
	server := streamingServer(t, "server", false)
	protoset := writeProtoset(t, schemaSet(true))
	args := []string{"--config", path, "crpc", server.URL + echoMethod, "--protoset", protoset, "-d", `{"text":"hello"}`}
	output, _, err := run(t, nil, args...)
	require.NoError(t, err)
	require.Len(t, strings.Split(strings.TrimSpace(output), "\n"), 2)
	require.NoError(t, os.WriteFile(path, []byte("global.format='plain'"), 0o600))
	withGlobal, _, err := run(t, nil, args...)
	require.NoError(t, err)
	require.Equal(t, output, withGlobal)
	_, _, err = run(t, nil, append(args, "--format", "json")...)
	require.ErrorIs(t, err, errInvalidCRPCFlags)
}

func TestSharedRPCMessageLimit(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "config.toml")
	require.NoError(t, os.WriteFile(path, []byte("rpc.max-message-size=1"), 0o600))
	_, _, err := run(t, nil, "--config", path, "crpc", "http://127.0.0.1:1"+echoMethod, "-d", `{"text":"hello"}`)
	require.ErrorContains(t, err, "artifact exceeds size limit")
}
