//go:build !windows

package config

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
	"golang.org/x/text/unicode/norm"
)

const lockPrefix = ".swys-config-"

func reservedLock(name string) bool {
	lower := strings.ToLower(name)
	return len(lower) == len(lockPrefix)+32+len(".lock") && strings.HasPrefix(lower, lockPrefix) && strings.HasSuffix(lower, ".lock")
}

// Keep the name bounded even for a NAME_MAX target. Normalize case and
// Unicode so aliases on case-insensitive volumes share a lock. Only the
// basename is relevant since the lock lives beside the resolved target.
func lockPath(target string) string {
	base := norm.NFC.String(strings.ToLower(filepath.Base(target)))
	sum := sha256.Sum256([]byte(base))
	return filepath.Join(filepath.Dir(target), fmt.Sprintf("%s%x.lock", lockPrefix, sum[:16]))
}

// Linux NFS clients emulate an exclusive flock with a write lock on a
// regular file. Keep this inode across replacements and process exits:
// unlinking the sidecar would strand waiters on the previous inode.
func openLock(target string) (*os.File, error) {
	if reservedLock(filepath.Base(target)) {
		return nil, fmt.Errorf("reserved lock path %s: %w", target, fs.ErrInvalid)
	}
	name := lockPath(target)
	info, err := os.Lstat(name)
	if err == nil && !privateLock(info) {
		return nil, fmt.Errorf("unsafe configuration lock %s: %w", name, fs.ErrInvalid)
	}
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("inspect configuration lock: %w", err)
	}
	const flags = os.O_RDWR | unix.O_NOFOLLOW | unix.O_NONBLOCK | unix.O_NOCTTY
	lock, err := os.OpenFile(name, flags|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // exclusive creation beside the resolved target
	if err == nil {
		// A restrictive umask must not strand a lock that cannot be reopened.
		if chmodErr := lock.Chmod(0o600); chmodErr != nil {
			return nil, errors.Join(chmodErr, lock.Close())
		}
	} else if errors.Is(err, fs.ErrExist) {
		lock, err = os.OpenFile(name, flags, 0) //nolint:gosec // no-follow and identity checked below
	}
	if err != nil {
		return nil, fmt.Errorf("open configuration lock: %w", err)
	}
	if err := checkLock(lock); err != nil {
		return nil, errors.Join(err, lock.Close())
	}
	return lock, nil
}

func privateLock(info fs.FileInfo) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && info.Mode() == 0o600 && info.Size() == 0 && st.Nlink == 1 && int(st.Uid) == os.Geteuid()
}

func tryLock(lock *os.File) (bool, error) {
	err := unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB)
	if errors.Is(err, unix.EWOULDBLOCK) || errors.Is(err, unix.EINTR) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("lock file: %w", err)
	}
	return true, nil
}
