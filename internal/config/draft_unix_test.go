//go:build !windows

package config

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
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
