package grpc_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestExampleGRPCConfiguredFormat(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "config.toml")
	require.NoError(t, os.WriteFile(path, []byte("[grpc]\nformat = 'json'\n"), 0o600))
	_, set, _ := grpcFixtureSchema(t)
	protoset := writeGRPCFixtureProtoset(t, set)
	args := []string{"--config", path, "grpc", "127.0.0.1:1", "--protoset", protoset}
	output, _, err := executeRootStreams(t, args...)
	require.NoError(t, err)
	require.Contains(t, output, `"`+grpcFixtureServiceName+`"`)
	output, _, err = executeRootStreams(t, append(args, "--format", "plain")...)
	require.NoError(t, err)
	require.Contains(t, output, grpcFixtureServiceName+"\n")
}

func TestGlobalFormatLeavesGRPCPayloadsAlone(t *testing.T) {
	t.Parallel()
	address, _, _ := startGRPCFixture(t, grpcFixtureReflectionBoth, false)
	path := filepath.Join(t.TempDir(), "config.toml")
	require.NoError(t, os.WriteFile(path, []byte("global.format='plain'"), 0o600))
	args := []string{"--config", path, "grpc", address, "--plaintext"}
	output, _, err := executeRootStreams(t, append(args, grpcFixtureMethodName, "--data", `{"text":"hello"}`)...)
	require.NoError(t, err)
	require.True(t, json.Valid([]byte(output)), "%s", output)
	require.NoError(t, os.WriteFile(path, []byte("global.format='json'"), 0o600))
	output, _, err = executeRootStreams(t, args...)
	require.NoError(t, err)
	require.True(t, json.Valid([]byte(output)), "%s", output)
	output, _, err = executeRootStreams(t, append(args, grpcFixtureServiceName, "--list", "--template=false")...)
	require.NoError(t, err)
	require.JSONEq(t, `["Echo","Watch"]`, output)
}

func TestSharedRPCMessageLimit(t *testing.T) {
	t.Parallel()
	address, _, _ := startGRPCFixture(t, grpcFixtureReflectionBoth, false)
	path := filepath.Join(t.TempDir(), "config.toml")
	require.NoError(t, os.WriteFile(path, []byte("rpc.max-message-size=1"), 0o600))
	args := []string{"--config", path, "grpc", address, grpcFixtureMethodName, "--plaintext", "--data", `{"text":"hello"}`}
	_, _, err := executeRootStreams(t, args...)
	require.ErrorContains(t, err, "request JSON exceeds 4 bytes")
	_, _, err = executeRootStreams(t, append(args, "--max-message-size", "4096")...)
	require.NoError(t, err)
}
