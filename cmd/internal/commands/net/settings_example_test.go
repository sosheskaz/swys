package net_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sosheskaz/swys/cmd"
	"github.com/sosheskaz/swys/cmd/internal/testcmd"
	"github.com/sosheskaz/swys/internal/netconn"
)

func TestExampleNetConnectConfiguredDefaults(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "config.toml")
	require.NoError(t, os.WriteFile(path, []byte(`[global]
verbose = true
encoding = "base64"

[net.connect]
encoding = "hex"
wait = "0s"
`), 0o600))
	address, result := startExampleUDPServer(t, []byte("ok"))
	root := cmd.NewCommandWithoutConfig()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	root.SetContext(ctx)
	stdout, stderr, err := testcmd.RunStreams(t, root, strings.NewReader("hello"),
		"--config", path, "net", "connect", "--udp", address)
	require.NoError(t, err)
	assert.Equal(t, "6f6b", string(stdout))
	assert.Contains(t, string(stderr), "connected udp ")
	request := <-result
	require.NoError(t, request.err)
	assert.Equal(t, "hello", request.request)
}

func TestNetConnectConfiguredWaitOverridesUDPDefault(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "config.toml")
	require.NoError(t, os.WriteFile(path, []byte("[net.connect]\nwait = '10ms'\nalpn = 'h2,,unused-with-udp'\n"), 0o600))
	listener := listenUDPTest(t)
	root := cmd.NewCommandWithoutConfig()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	root.SetContext(ctx)
	_, _, err := testcmd.RunStreams(t, root, strings.NewReader("request"),
		"--config", path, "net", "connect", "--udp", listener.LocalAddr().String())
	require.ErrorIs(t, err, netconn.ErrUDPResponseTimeout)
	require.ErrorContains(t, err, "after 10ms")
}
