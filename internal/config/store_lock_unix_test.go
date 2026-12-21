//go:build !windows

package config

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func TestWriterLockUsesWritableSidecarAcrossAliases(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	target := filepath.Join(dir, "config.toml")
	path := lockPath(filepath.Join(dir, "config.toml"))
	alias := filepath.Join(t.TempDir(), "alias.toml")

	require.NoError(t, os.WriteFile(target, []byte("a = 1"), 0o600))
	require.NoError(t, os.Symlink(target, alias))
	_, err := Read(alias)
	require.NoError(t, err)
	require.NoFileExists(t, path)

	// NFS emulates an exclusive flock via a write lock on a regular file.
	lock, err := Writer{}.lockTarget(t.Context(), target)
	require.NoError(t, err)
	defer func() { assert.NoError(t, lock.Close()) }()
	info, err := lock.Stat()
	require.NoError(t, err)
	require.True(t, info.Mode().IsRegular(), "lock descriptor must be a regular file")
	assert.Equal(t, fs.FileMode(0o600), info.Mode())
	flags, err := unix.FcntlInt(lock.Fd(), unix.F_GETFL, 0)
	require.NoError(t, err)
	assert.Equal(t, unix.O_RDWR, flags&unix.O_ACCMODE)
	actual, err := os.Lstat(path)
	require.NoError(t, err)
	require.True(t, os.SameFile(info, actual))
	data, err := Read(alias)
	require.NoError(t, err)
	require.Equal(t, "a = 1", string(data))

	// A writer through a symlink in another directory must wait on this
	// exact lock and honor its deadline while waiting.
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 25*time.Millisecond)
		defer cancel()
		err := Update(ctx, alias, true, func([]byte) ([]byte, error) {
			t.Error("alias bypassed the held lock")
			return nil, nil
		})
		require.ErrorIs(t, err, context.DeadlineExceeded)
	})
	assert.NoFileExists(t, lockPath(alias))
}

func TestWriterLockRejectsUnsafePaths(t *testing.T) {
	t.Parallel()
	for name, setup := range map[string]func(t *testing.T, lock, target string){
		"symlink":   func(t *testing.T, lock, target string) { t.Helper(); require.NoError(t, os.Symlink(target, lock)) },
		"hard link": func(t *testing.T, lock, target string) { t.Helper(); require.NoError(t, os.Link(target, lock)) },
		"FIFO":      func(t *testing.T, lock, _ string) { t.Helper(); require.NoError(t, unix.Mkfifo(lock, 0o600)) },
		"public file": func(t *testing.T, lock, _ string) {
			t.Helper()
			require.NoError(t, os.WriteFile(lock, nil, 0o600))
			require.NoError(t, os.Chmod(lock, 0o644))
		},
		"unrelated file": func(t *testing.T, lock, _ string) {
			t.Helper()
			require.NoError(t, os.WriteFile(lock, []byte("other"), 0o600))
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			target := filepath.Join(dir, "config.toml")
			lock := lockPath(filepath.Join(dir, "config.toml"))
			require.NoError(t, os.WriteFile(target, nil, 0o600))
			setup(t, lock, target)
			err := Update(t.Context(), target, false, func([]byte) ([]byte, error) {
				t.Error("unsafe lock allowed edit")
				return []byte("a = 2"), nil
			})
			require.ErrorIs(t, err, fs.ErrInvalid)
			data, err := Read(target)
			require.NoError(t, err)
			assert.Empty(t, data)
		})
	}
}

func TestWriterLockReservedAndMissing(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	lock := lockPath(filepath.Join(dir, "config.toml"))
	edit := func([]byte) ([]byte, error) { t.Error("unexpected edit"); return []byte("a = 2"), nil }
	err := Update(t.Context(), filepath.Join(dir, "config.toml"), false, edit)
	require.ErrorIs(t, err, fs.ErrNotExist)
	require.NoFileExists(t, lock)
	err = Update(t.Context(), lock, true, edit)
	require.ErrorIs(t, err, fs.ErrInvalid)
	require.NoFileExists(t, lock)

	alias := filepath.Join(t.TempDir(), "config.toml")
	require.NoError(t, os.WriteFile(lock, nil, 0o600))
	require.NoError(t, os.Symlink(lock, alias))
	require.ErrorIs(t, Update(t.Context(), alias, true, edit), fs.ErrInvalid)
}

func TestWriterLockReplacedDuringEdit(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	target := filepath.Join(dir, "config.toml")
	lock := lockPath(filepath.Join(dir, "config.toml"))
	require.NoError(t, os.WriteFile(target, []byte("a = 1"), 0o600))
	err := Update(t.Context(), target, false, func([]byte) ([]byte, error) {
		if removeErr := os.Remove(lock); removeErr != nil {
			return nil, fmt.Errorf("remove sidecar: %w", removeErr)
		}
		if writeErr := os.WriteFile(lock, nil, 0o600); writeErr != nil {
			return nil, fmt.Errorf("replace sidecar: %w", writeErr)
		}
		return []byte("a = 2"), nil
	})
	require.ErrorIs(t, err, ErrConflict)
	data, err := Read(target)
	require.NoError(t, err)
	assert.Equal(t, "a = 1", string(data))
	leftovers, err := filepath.Glob(filepath.Join(dir, ".swys-*.tmp"))
	require.NoError(t, err)
	assert.Empty(t, leftovers)
}

func TestWriterLockScopesUnrelatedConfigurations(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	first, err := Writer{}.lockTarget(t.Context(), filepath.Join(dir, "first.toml"))
	require.NoError(t, err)
	require.NoError(t, first.Close())
	// An inaccessible lock for another user's configuration in a shared
	// directory must not interfere with this target, even at NAME_MAX.
	require.NoError(t, os.Chmod(first.Name(), 0o400))
	target := filepath.Join(dir, strings.Repeat("a", 255))
	require.NoError(t, Update(t.Context(), target, true, func([]byte) ([]byte, error) {
		return []byte("a = 1"), nil
	}))
}
