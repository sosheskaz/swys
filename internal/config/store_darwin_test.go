package config

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestUpdatePreservesExistingDarwinACL(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "config.toml")
	require.NoError(t, os.WriteFile(path, []byte("a = 1"), 0o600))
	target, err := filepath.EvalSymlinks(path)
	require.NoError(t, err)
	snap, err := readFile(path, true)
	require.NoError(t, err)
	output, err := exec.CommandContext(t.Context(), "/bin/chmod", "+a", "_www deny read", path).CombinedOutput()
	require.NoError(t, err, "%s", output)
	require.ErrorIs(t, snap.check(path, target, snap.info), ErrConflict)
	before, err := os.Stat(path)
	require.NoError(t, err)
	err = Update(t.Context(), path, false, func([]byte) ([]byte, error) { return []byte("a = 2"), nil })
	require.ErrorContains(t, err, "ACL")
	after, err := os.Stat(path)
	require.NoError(t, err)
	assert.True(t, os.SameFile(before, after))
	got, err := Read(path)
	require.NoError(t, err)
	assert.Equal(t, "a = 1", string(got))
}
