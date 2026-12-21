//go:build !windows

package config

import (
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func TestUpdateThroughLink(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	link := filepath.Join(dir, "config.toml")
	target := filepath.Join(dir, "dotfile")
	require.NoError(t, os.Symlink("dotfile", link))
	err := Update(t.Context(), link, true, func([]byte) ([]byte, error) {
		t.Fatal("unexpected edit through dangling link")
		return nil, nil
	})
	require.ErrorIs(t, err, fs.ErrNotExist)
	require.NoFileExists(t, target)

	require.NoError(t, os.WriteFile(target, []byte("a = 1"), 0o600))
	require.NoError(t, os.Chmod(target, 0o640))
	require.NoError(t, Update(t.Context(), link, false, func(data []byte) ([]byte, error) {
		data[len(data)-1] = '2'
		return data, nil
	}))
	got, err := os.Readlink(link)
	require.NoError(t, err)
	assert.Equal(t, "dotfile", got)
	info, err := os.Stat(target)
	require.NoError(t, err)
	assert.Equal(t, fs.FileMode(0o640), info.Mode().Perm())
	data, err := Read(link)
	require.NoError(t, err)
	assert.Equal(t, "a = 2", string(data))

	other := filepath.Join(dir, "other")
	require.NoError(t, os.WriteFile(other, []byte("a = 3"), 0o600))
	err = Update(t.Context(), link, false, func([]byte) ([]byte, error) {
		assert.NoError(t, os.Remove(link))
		assert.NoError(t, os.Symlink(other, link))
		return []byte("a = 4"), nil
	})
	require.ErrorIs(t, err, ErrConflict)
	data, err = Read(target)
	require.NoError(t, err)
	assert.Equal(t, "a = 2", string(data))
	data, err = Read(link)
	require.NoError(t, err)
	assert.Equal(t, "a = 3", string(data))
}

func TestConfigRejectsFIFOBeforeReading(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "config.toml")
	require.NoError(t, unix.Mkfifo(path, 0o600))
	_, err := Read(path)
	require.ErrorIs(t, err, errSpecialFile)
	err = Update(t.Context(), path, true, func([]byte) ([]byte, error) {
		t.Fatal("unexpected edit of FIFO")
		return nil, nil
	})
	require.ErrorIs(t, err, errSpecialFile)
}

func TestUpdateRefusesToSplitHardLinks(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "config.toml")
	require.NoError(t, os.WriteFile(path, []byte("a = 1"), 0o600))
	require.NoError(t, os.Link(path, filepath.Join(dir, "alias.toml")))
	err := Update(t.Context(), path, false, func([]byte) ([]byte, error) { return []byte("a = 2"), nil })
	require.ErrorContains(t, err, "hard link")
	got, err := Read(path)
	require.NoError(t, err)
	assert.Equal(t, "a = 1", string(got))
}
