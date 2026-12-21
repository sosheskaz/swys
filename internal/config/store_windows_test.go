package config

import (
	"io/fs"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestUpdateRejectsLockPathAsTarget(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), ".SWYS-Config.Lock")
	err := Update(t.Context(), path, false, func([]byte) ([]byte, error) {
		t.Fatal("lock file was used as the configuration")
		return nil, nil
	})
	require.ErrorIs(t, err, fs.ErrInvalid)
	require.NoFileExists(t, path)
}
