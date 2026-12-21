package config_test

import (
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sosheskaz/swys/cmd"
	"github.com/sosheskaz/swys/cmd/internal/testcmd"
)

func TestExampleConfigEditLock(t *testing.T) {
	run := func(args ...string) string {
		t.Helper()
		stdout, stderr, err := testcmd.RunStreams(t, cmd.NewCommand(), nil, args...)
		require.NoError(t, err)
		require.Empty(t, stderr)
		return string(stdout)
	}

	const key = "config.edit.lock"
	require.Equal(t, "true\n", run("--no-config", "config", "get", key))
	list := run("--no-config", "config", "list", "-f", "plain")
	require.Contains(t, list, "config.edit.lock = true")
	require.Contains(t, list, "SWYS_CONFIG_EDIT_LOCK")

	file := filepath.Join(t.TempDir(), "config.toml")
	const contents = "config.edit.lock = false\n"
	testcmd.WriteOwnerOnlyFixture(t, file, contents)
	t.Setenv("SWYS_CONFIG_EDIT_LOCK", "")
	require.NoError(t, os.Unsetenv("SWYS_CONFIG_EDIT_LOCK"))
	require.Equal(t, "false\n", run("--config", file, "config", "get", key))
	editor := editorCommand(t)
	t.Setenv("VISUAL", editor+" save")
	t.Setenv("EDITOR", editor+" fail")
	_, stderr, err := testcmd.RunStreams(t, cmd.NewCommand(), strings.NewReader(contents), "--config", file, "config", "edit")
	require.NoError(t, err, "%s", stderr)
	require.Contains(t, string(stderr), contents)
	checkEditorLock(t, file, false)

	t.Setenv("SWYS_CONFIG_EDIT_LOCK", "true")
	require.Equal(t, "true\n", run("--config", file, "config", "get", key))
}

func TestExampleConfigEdit(t *testing.T) {
	const original = "[broken\n"
	const replacement = "# repaired by hand\n[http]\ntimeout = '7s'\n"
	file := filepath.Join(t.TempDir(), "my settings.toml")
	testcmd.WriteOwnerOnlyFixture(t, file, original)
	before, err := os.Open(file)
	require.NoError(t, err)
	info, statErr := before.Stat()
	require.NoError(t, before.Close())
	require.NoError(t, statErr)

	editor := editorCommand(t)
	t.Setenv("VISUAL", editor+" save")
	t.Setenv("EDITOR", editor+" fail")
	t.Setenv("SWYS_CONFIG_EDIT_LOCK", "")
	require.NoError(t, os.Unsetenv("SWYS_CONFIG_EDIT_LOCK"))
	t.Setenv("SWYS_HTTP_TIMEOUT", "invalid-environment-duration")
	stdout, stderr, err := testcmd.RunStreams(t, cmd.NewCommand(), strings.NewReader(replacement),
		"--config", file, "config", "edit")
	require.NoError(t, err, "%s", stderr)
	require.Contains(t, string(stderr), original)
	require.Equal(t, "config.toml", filepath.Base(string(stdout)))
	require.NoDirExists(t, filepath.Dir(string(stdout)))
	checkEditorLock(t, file, true)
	after, err := os.Stat(file)
	require.NoError(t, err)
	require.False(t, os.SameFile(info, after), "the save must replace the original file")
	content, err := os.ReadFile(file)
	require.NoError(t, err)
	require.Equal(t, replacement, string(content))
}

func TestExampleConfigEditResume(t *testing.T) {
	const original = "http.timeout = '2s'\n"
	const draft = "# keep this comment\n[http]\nfake = '7s'\nfollow = true\n"
	const repaired = "# keep this comment\n[http]\ntimeout = '7s'\nfollow = true\n"
	dir := t.TempDir()
	file := filepath.Join(dir, "live.toml")
	backup := filepath.Join(dir, "saved draft.toml")
	testcmd.WriteOwnerOnlyFixture(t, file, original)
	testcmd.WriteOwnerOnlyFixture(t, backup, draft)
	t.Setenv("VISUAL", editorCommand(t)+" save")
	stdout, stderr, err := testcmd.RunStreams(t, cmd.NewCommand(), strings.NewReader(repaired),
		"--config", file, "config", "edit", "--resume", backup)
	require.NoError(t, err, "%s", stderr)
	require.Equal(t, draft, string(stderr), "editor must see the whole saved draft")
	require.NotEqual(t, backup, string(stdout))
	require.NoDirExists(t, filepath.Dir(string(stdout)))
	got, err := os.ReadFile(file)
	require.NoError(t, err)
	require.Equal(t, repaired, string(got))
	got, err = os.ReadFile(backup)
	require.NoError(t, err)
	require.Equal(t, draft, string(got))
}

func TestConfigEditKeepsFailedDraft(t *testing.T) {
	const original = "http.timeout = '2s'\n"
	for _, tc := range []struct{ name, action, lock, draft, failure string }{
		{"invalid file despite valid environment", "save", "--lock=true", "http.timeout = 'oops'\n", "http.timeout"},
		{"editor failed after saving", "fail", "--lock=false", "http.timeout = '3s'\n", "exit status 7"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			file := filepath.Join(t.TempDir(), "settings.toml")
			testcmd.WriteOwnerOnlyFixture(t, file, original)
			t.Setenv("VISUAL", "")
			t.Setenv("EDITOR", editorCommand(t)+" "+tc.action)
			t.Setenv("SWYS_HTTP_TIMEOUT", "1s")
			t.Setenv("SWYS_CONFIG_EDIT_LOCK", "ignored-by-explicit-flag")
			stdout, stderr, err := testcmd.RunStreams(t, cmd.NewCommand(), strings.NewReader(tc.draft),
				"--config", file, "config", "edit", tc.lock)
			require.ErrorContains(t, err, tc.failure, "%s", stderr)
			checkEditorLock(t, file, tc.lock == "--lock=true")
			draft := string(stdout)
			require.Equal(t, "config.toml", filepath.Base(draft))
			require.ErrorContains(t, err, draft)
			require.ErrorContains(t, err, "config edit --resume ")
			require.ErrorContains(t, err, file)
			require.ErrorContains(t, err, tc.lock)
			require.NotContains(t, string(stderr), "Reopen this draft?")
			content, readErr := os.ReadFile(draft)
			require.NoError(t, readErr)
			require.Equal(t, tc.draft, string(content))
			content, readErr = os.ReadFile(file)
			require.NoError(t, readErr)
			require.Equal(t, original, string(content))
		})
	}
}

func checkEditorLock(t *testing.T, file string, want bool) {
	t.Helper()
	// Each edit starts in a fresh directory. Lock files persist after release.
	locks, err := filepath.Glob(filepath.Join(filepath.Dir(file), ".swys-config*.lock"))
	require.NoError(t, err)
	require.Equal(t, want, len(locks) != 0, "writer lock for %s", file)
}

func editorCommand(t *testing.T) string {
	t.Helper()
	executable, err := os.Executable()
	require.NoError(t, err)
	// Keep recovery drafts inside the test's cleanup boundary.
	dir := t.TempDir()
	for _, name := range []string{"TMPDIR", "TEMP", "TMP"} {
		t.Setenv(name, dir)
	}
	quoted := strconv.Quote(executable)
	if runtime.GOOS == "windows" {
		quoted = `"` + executable + `"`
	}
	return quoted + ` -test.run=^TestConfigEditorProcess$ -- swys-config-editor --literal "$SWYS_CONFIG_EDIT_LOCK value"`
}

func TestConfigEditorProcess(t *testing.T) { //nolint:paralleltest // the subprocess exits after writing its draft
	marker := slices.Index(os.Args, "swys-config-editor")
	if marker < 0 {
		return
	}
	args := os.Args[marker+1:]
	require.Len(t, args, 4)
	require.Equal(t, []string{"--literal", "$SWYS_CONFIG_EDIT_LOCK value"}, args[:2])
	draft := args[3]
	require.True(t, filepath.IsAbs(draft))
	testcmd.AssertPrivateOutput(t, draft)
	if runtime.GOOS != "windows" {
		info, err := os.Stat(filepath.Dir(draft))
		require.NoError(t, err)
		require.Zero(t, info.Mode().Perm()&0o077)
	}
	original, err := os.ReadFile(draft)
	require.NoError(t, err)
	_, err = os.Stderr.Write(original)
	require.NoError(t, err)
	replacement, err := io.ReadAll(os.Stdin)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(draft, replacement, 0o600))
	_, err = os.Stdout.WriteString(draft)
	require.NoError(t, err)
	if args[2] == "fail" {
		os.Exit(7)
	}
	os.Exit(0)
}
