package dns_test

import (
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sosheskaz/swys/cmd"
)

func TestExampleDNSConfiguredPort(t *testing.T) {
	t.Parallel()

	host, port, conn, done := startUDPFixture(t, standardDNSReply)
	t.Cleanup(func() {
		assert.NoError(t, conn.Close())
		assert.NoError(t, <-done)
	})
	path := filepath.Join(t.TempDir(), "config.toml")
	require.NoError(t, os.WriteFile(path, []byte("[dns]\nselect = 'values'\nport = "+port+"\n"), 0o600))

	stdout, _, err := executeRootCommandStreams(t, cmd.NewCommandWithoutConfig(),
		"--config", path, "dig", "fixture.example", "@"+host)
	require.NoError(t, err)
	assert.Equal(t, "192.0.2.44\n", stdout)

	stdout, _, err = executeRootCommandStreams(t, cmd.NewCommandWithoutConfig(),
		"--config", path, "dns", "--resolver", "system", "::1", "AAAA")
	require.NoError(t, err)
	assert.Equal(t, "::1\n", stdout)
}

func TestDNSEndpointPortTakesPrecedenceOverInvalidDefault(t *testing.T) {
	t.Parallel()

	host, port, conn, done := startUDPFixture(t, standardDNSReply)
	t.Cleanup(func() {
		assert.NoError(t, conn.Close())
		assert.NoError(t, <-done)
	})
	path := filepath.Join(t.TempDir(), "config.toml")
	require.NoError(t, os.WriteFile(path, []byte("[dns]\nport = 70000\n"), 0o600))
	stdout, _, err := executeRootCommandStreams(t, cmd.NewCommandWithoutConfig(),
		"--config", path, "dns", "fixture.example", "@"+net.JoinHostPort(host, port), "--select", "values")
	require.NoError(t, err)
	assert.Equal(t, "192.0.2.44\n", stdout)
}
