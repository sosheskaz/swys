package config_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sosheskaz/swys/cmd"
	"github.com/sosheskaz/swys/cmd/internal/testcmd"
)

func TestExampleConfigDefaults(t *testing.T) {
	t.Parallel()
	file := filepath.Join(t.TempDir(), "config.toml")
	run := func(args ...string) string {
		t.Helper()
		stdout, stderr, err := testcmd.RunStreams(t, cmd.NewCommandWithoutConfig(), nil, append([]string{"--config", file, "config"}, args...)...)
		require.NoError(t, err)
		require.Empty(t, stderr)
		return string(stdout)
	}

	require.Equal(t, file+"\n", run("path"))
	require.Empty(t, run("set", "network.timeout", "30s"))
	require.Empty(t, run("set", "http.timeout", "2m"))
	require.Empty(t, run("validate"))
	require.Equal(t, "2m\n", run("get", "http.timeout"))
	require.Contains(t, run("get", "http.timeout", "--explain"), "30s")
	require.Empty(t, run("unset", "http.timeout"))
	require.Equal(t, "30s\n", run("get", "http.timeout"))

	content, err := os.ReadFile(file)
	require.NoError(t, err)
	require.Contains(t, string(content), "[network]\n# ")
	require.NotContains(t, string(content), "2m")
}

func TestRepairInvalidDefaultsIndividually(t *testing.T) {
	t.Parallel()
	file := filepath.Join(t.TempDir(), "config.toml")
	require.NoError(t, os.WriteFile(file, []byte("dns.timeout='bad'\nhttp.timeout='bad'\n"), 0o600))
	run := func(args ...string) error {
		t.Helper()
		_, _, err := testcmd.RunStreams(t, cmd.NewCommandWithoutConfig(), nil, append([]string{"--config", file, "config"}, args...)...)
		return err
	}
	require.NoError(t, run("set", "dns.timeout", "2s"))
	require.ErrorContains(t, run("validate"), "http.timeout")
	require.NoError(t, run("unset", "http.timeout"))
	require.NoError(t, run("validate"))
}

func TestExampleGlobalFormat(t *testing.T) {
	t.Parallel()
	file := filepath.Join(t.TempDir(), "config.toml")
	run := func(args ...string) string {
		t.Helper()
		out, _, err := testcmd.RunStreams(t, cmd.NewCommandWithoutConfig(), nil, append([]string{"--config", file, "config"}, args...)...)
		require.NoError(t, err)
		return string(out)
	}
	run("set", "global.format", "json")
	require.Equal(t, "json\n", run("get", "dns.format"))
	run("set", "dns.format", "plain")
	require.Equal(t, "plain\n", run("get", "dns.format"))
	require.Equal(t, "json\n", run("get", "cert.inspect.format"))
	_, _, err := testcmd.RunStreams(t, cmd.NewCommandWithoutConfig(), nil, "--config", file, "config", "set", "global.format", "pem")
	require.Error(t, err)
	require.Equal(t, "json\n", run("get", "global.format"))
}
