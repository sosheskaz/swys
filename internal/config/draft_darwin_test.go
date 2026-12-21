package config

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sosheskaz/swys/internal/securefile"
)

func TestEditDraftRejectsInheritedDirectoryAccess(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.toml")
	dir := t.TempDir()
	output, err := exec.CommandContext(t.Context(), "/bin/chmod", "+a", "everyone allow read,search,file_inherit,directory_inherit", dir).CombinedOutput()
	require.NoError(t, err, "%s", output)
	t.Setenv("TMPDIR", dir)
	err = EditDraft(t.Context(), path, false, func(string) error {
		t.Error("editor could leave readable backups")
		return nil
	}, func([]byte) error { return nil })
	require.ErrorIs(t, err, securefile.ErrNotOwnerOnly)
	files, err := os.ReadDir(dir)
	require.NoError(t, err)
	require.Empty(t, files)
}
