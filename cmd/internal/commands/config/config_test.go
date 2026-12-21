package config_test

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sosheskaz/swys/cmd"
	"github.com/sosheskaz/swys/cmd/internal/testcmd"
	"github.com/sosheskaz/swys/internal/config"
)

func TestWaitingWriterReportsContentionOnce(t *testing.T) {
	t.Parallel()
	file := filepath.Join(t.TempDir(), "config.toml")
	require.NoError(t, os.WriteFile(file, []byte("http.timeout = '1s'\n"), 0o600))
	err := config.Update(t.Context(), file, false, func(original []byte) ([]byte, error) {
		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
			defer cancel()
			root := cmd.NewCommandWithoutConfig()
			root.SetContext(ctx)
			stdout, stderr, err := testcmd.RunStreams(t, root, nil, "--config", file, "config", "set", "http.timeout", "5s")
			require.ErrorIs(t, err, context.DeadlineExceeded)
			require.Empty(t, stdout)
			require.Equal(t, "swys: waiting for the configuration writer lock (Ctrl-C to cancel)\n", string(stderr))
		})
		return original, nil
	})
	require.NoError(t, err)
}

func TestListAndGetReportTheSameResolvedSetting(t *testing.T) {
	t.Parallel()
	file := filepath.Join(t.TempDir(), "config.toml")
	require.NoError(t, os.WriteFile(file, []byte("[http]\nfollow = false\n"), 0o600))
	run := func(args ...string) []byte {
		t.Helper()
		args = append([]string{"--config", file, "--style", "rich", "config"}, args...)
		stdout, stderr, err := testcmd.RunStreams(t, cmd.NewCommandWithoutConfig(), nil, args...)
		require.NoError(t, err)
		require.Empty(t, stderr)
		return stdout
	}

	var entries []json.RawMessage
	require.NoError(t, json.Unmarshal(run("list", "--format", "json"), &entries))
	keys := make([]string, 0, len(entries))
	var follow json.RawMessage
	for _, entry := range entries {
		var setting struct {
			Key string `json:"key"`
		}
		require.NoError(t, json.Unmarshal(entry, &setting))
		keys = append(keys, setting.Key)
		if setting.Key == "http.follow" {
			follow = entry
		}
	}
	require.NotEmpty(t, follow)
	assert.NotContains(t, keys, "http.insecure")
	assert.NotContains(t, keys, "global.output")
	assert.JSONEq(t, string(follow), string(run("get", "http.follow", "-f", "json")))
	assert.Equal(t, "false\n", string(run("get", "http.follow")))
	plain := string(run("list", "-f", "plain"))
	assert.Contains(t, plain, "SWYS_HTTP_FOLLOW")
	assert.NotContains(t, plain, "\x1b")
}

func TestManagementRejectsOutputBeforeAnyMutation(t *testing.T) {
	t.Parallel()
	file := filepath.Join(t.TempDir(), "config.toml")
	const original = "[http]\nfollow = false\n"
	require.NoError(t, os.WriteFile(file, []byte(original), 0o600))
	for _, args := range [][]string{{"set", "http.follow", "true"}, {"list"}} {
		args = append([]string{"--config", file, "--output", file, "config"}, args...)
		stdout, _, err := testcmd.RunStreams(t, cmd.NewCommandWithoutConfig(), nil, args...)
		require.ErrorContains(t, err, "--output")
		assert.Empty(t, stdout)
		content, readErr := os.ReadFile(file)
		require.NoError(t, readErr)
		require.Equal(t, original, string(content))
	}
}

func TestRecoveryAndCompletionsIgnoreBrokenFile(t *testing.T) {
	t.Parallel()
	file := filepath.Join(t.TempDir(), "config.toml")
	require.NoError(t, os.WriteFile(file, []byte("[broken"), 0o600))
	stdout, _, err := testcmd.RunStreams(t, cmd.NewCommandWithoutConfig(), nil, "--config", file, "config", "path")
	require.NoError(t, err)
	assert.Equal(t, file+"\n", string(stdout))

	for _, test := range []struct {
		want string
		args []string
	}{
		{"http.follow", []string{"get", "http.foll"}},
		{"false", []string{"set", "http.follow", "fa"}},
		{"json", []string{"list", "--format", "j"}},
	} {
		args := append([]string{"__completeNoDesc", "--config", file, "config"}, test.args...)
		output, _, completeErr := testcmd.RunStreams(t, cmd.NewCommandWithCompletions(), nil, args...)
		require.NoError(t, completeErr, "%v", test.args)
		assert.Equal(t, test.want+"\n:4\n", string(output), "%v", test.args)
	}
}

func TestReadCommandsPropagateWriteFailures(t *testing.T) {
	t.Parallel()
	file := filepath.Join(t.TempDir(), "config.toml")
	require.NoError(t, os.WriteFile(file, nil, 0o600))
	for _, args := range [][]string{{"path"}, {"get", "http.timeout", "--format", "json"}, {"list"}} {
		args = append([]string{"--config", file, "config"}, args...)
		err := testcmd.Run(t, cmd.NewCommandWithoutConfig(), nil, failingWriter{}, io.Discard, args...)
		assert.ErrorIs(t, err, io.ErrClosedPipe, "%v", args)
	}
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

func TestInvalidSettingReportsValueAndConstraint(t *testing.T) {
	t.Parallel()
	file := filepath.Join(t.TempDir(), "config.toml")
	for _, tc := range []struct{ key, value, constraint string }{
		{"http.timeout", "-13s", "nonnegative duration"},
		{"dns.port", "65536", "1 to 65535"},
		{"http.http", "2\ninvalid", "expected one of"},
		{"rpc.max-message-size", "-1024", "positive"},
	} {
		_, _, err := testcmd.RunStreams(t, cmd.NewCommandWithoutConfig(), nil, "--config", file, "config", "set", "--", tc.key, tc.value)
		require.ErrorContains(t, err, tc.key)
		require.ErrorContains(t, err, strconv.Quote(tc.value))
		require.ErrorContains(t, err, tc.constraint)
	}
	require.NoFileExists(t, file)
}
