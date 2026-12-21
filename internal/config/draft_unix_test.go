//go:build !windows

package config

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	"github.com/sosheskaz/swys/internal/securefile"
)

func TestEditDraftRejectsLinksAndPipes(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "config.toml")
	require.NoError(t, os.WriteFile(path, []byte("a = 1"), 0o600))
	for _, kind := range []string{"symlink", "fifo"} {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			var draft string
			err := EditDraft(t.Context(), path, false, func(name string) error {
				draft = name
				require.NoError(t, os.Remove(name))
				if kind == "symlink" {
					require.NoError(t, os.Symlink(path, name))
				} else {
					require.NoError(t, unix.Mkfifo(name, 0o600))
				}
				return nil
			}, func([]byte) error { t.Error("unexpected validation"); return nil })
			require.ErrorIs(t, err, errSpecialFile)
			assert.NoDirExists(t, filepath.Dir(draft))
		})
	}
}

func TestEditDraftTempParentPermissions(t *testing.T) {
	for _, tc := range []struct {
		name  string
		mode  os.FileMode
		allow bool
	}{
		{"private", 0o700, true},
		{"group writable", 0o775, false},
		{"world writable", 0o777, false},
		{"sticky", 0o777 | os.ModeSticky, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			parent := t.TempDir()
			require.NoError(t, os.Chmod(parent, tc.mode))
			t.Setenv("TMPDIR", parent)
			path := filepath.Join(t.TempDir(), "config.toml")
			started := false
			err := EditDraft(t.Context(), path, false, func(string) error {
				started = true
				return nil
			}, func([]byte) error { return nil })
			if tc.allow {
				require.NoError(t, err)
				require.True(t, started)
			} else {
				require.ErrorIs(t, err, securefile.ErrNotOwnerOnly)
				require.ErrorContains(t, err, "TMPDIR")
				require.ErrorContains(t, err, "0700")
				require.False(t, started)
			}
		})
	}
}

func TestEditDraftRejectsReplacedDraftDirectory(t *testing.T) {
	parent := t.TempDir()
	t.Setenv("TMPDIR", parent)
	path := filepath.Join(t.TempDir(), "config.toml")
	require.NoError(t, os.WriteFile(path, []byte("a = 1"), 0o600))
	var replacement string
	err := EditDraft(t.Context(), path, false, func(name string) error {
		dir := filepath.Dir(name)
		require.NoError(t, os.Rename(dir, dir+".moved"))
		require.NoError(t, os.Mkdir(dir, 0o700))
		replacement = name
		return os.WriteFile(name, []byte("a = 2"), 0o600)
	}, func([]byte) error { return nil })
	require.ErrorIs(t, err, ErrConflict)
	got, err := Read(path)
	require.NoError(t, err)
	require.Equal(t, "a = 1", string(got))
	got, err = Read(replacement)
	require.NoError(t, err)
	require.Equal(t, "a = 2", string(got))
}
