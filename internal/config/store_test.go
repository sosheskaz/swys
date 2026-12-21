package config

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDefaultPath(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", dir)
	if runtime.GOOS == "windows" {
		t.Setenv("APPDATA", dir)
		t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	}
	got, err := DefaultPath()
	require.NoError(t, err)
	assert.Equal(t, filepath.Join(dir, "swys", "config.toml"), got)
	if runtime.GOOS != "windows" {
		t.Setenv("XDG_CONFIG_HOME", "")
		t.Setenv("HOME", dir)
		got, err = DefaultPath()
		require.NoError(t, err)
		assert.Equal(t, filepath.Join(dir, ".config", "swys", "config.toml"), got)
	}
}

func TestUpdateCreateNoopAndFailure(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "nested", "config.toml")
	_, err := Read(path)
	require.ErrorIs(t, err, fs.ErrNotExist)
	err = Update(t.Context(), path, false, func([]byte) ([]byte, error) {
		t.Fatal("unexpected edit of a missing file")
		return nil, nil
	})
	require.ErrorIs(t, err, fs.ErrNotExist)
	require.NoDirExists(t, filepath.Dir(path))

	const original = "value = true\n"
	require.NoError(t, Update(t.Context(), path, true, func(data []byte) ([]byte, error) {
		assert.Empty(t, data)
		return []byte(original), nil
	}))
	before, err := os.Stat(path)
	require.NoError(t, err)
	if runtime.GOOS != "windows" {
		assert.Equal(t, fs.FileMode(0o600), before.Mode().Perm())
	}

	require.NoError(t, Update(t.Context(), path, true, func(data []byte) ([]byte, error) { return data, nil }))
	err = Update(t.Context(), path, false, func([]byte) ([]byte, error) { return nil, fs.ErrInvalid })
	require.ErrorIs(t, err, fs.ErrInvalid)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	err = Update(ctx, path, false, func(data []byte) ([]byte, error) {
		cancel()
		return append(data, '#'), nil
	})
	require.ErrorIs(t, err, context.Canceled)
	after, err := os.Stat(path)
	require.NoError(t, err)
	assert.True(t, os.SameFile(before, after))
	got, err := Read(path)
	require.NoError(t, err)
	assert.Equal(t, original, string(got))
	leftovers, err := filepath.Glob(filepath.Join(filepath.Dir(path), ".swys-*.tmp"))
	require.NoError(t, err)
	assert.Empty(t, leftovers)
}

func TestUpdateConflict(t *testing.T) {
	t.Parallel()
	for _, exists := range []bool{false, true} {
		name := "creation"
		if exists {
			name = "change"
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			path := filepath.Join(t.TempDir(), "config.toml")
			if exists {
				require.NoError(t, os.WriteFile(path, []byte("a = 0"), 0o600))
			}
			err := Update(t.Context(), path, true, func([]byte) ([]byte, error) {
				if writeErr := os.WriteFile(path, []byte("a = 1"), 0o600); writeErr != nil {
					return nil, errors.Join(fs.ErrInvalid, writeErr)
				}
				return []byte("a = 2"), nil
			})
			require.ErrorIs(t, err, ErrConflict)
			got, err := Read(path)
			require.NoError(t, err)
			assert.Equal(t, "a = 1", string(got))
		})
	}
}

func TestUpdateConcurrentWriters(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "config.toml")
	const writers = 6
	errs := make(chan error, writers)
	var wg sync.WaitGroup
	for range writers {
		wg.Go(func() {
			errs <- Update(t.Context(), path, true, func(data []byte) ([]byte, error) {
				return append(data, '#'), nil
			})
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		require.NoError(t, err)
	}
	got, err := Read(path)
	require.NoError(t, err)
	assert.Equal(t, bytes.Repeat([]byte("#"), writers), got)
}

func TestConfigurationSizeLimit(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "config.toml")
	large := make([]byte, maxConfigBytes+1)
	err := Update(t.Context(), path, true, func([]byte) ([]byte, error) { return large, nil })
	require.ErrorIs(t, err, errConfigTooLarge)
	require.NoFileExists(t, path)
	require.NoError(t, os.WriteFile(path, large, 0o600))
	_, err = Read(path)
	require.ErrorIs(t, err, errConfigTooLarge)
}
