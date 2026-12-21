//go:build !windows

package config

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/sosheskaz/swys/internal/securefile"
)

const readFlags = unix.O_NONBLOCK | unix.O_NOCTTY

// The directory inode survives replacement and is shared by symlink aliases.
func openLock(target string) (*os.File, error) {
	dir := filepath.Dir(target)
	f, err := os.OpenFile(dir, os.O_RDONLY|unix.O_DIRECTORY, 0) //nolint:gosec // lock the resolved target's parent
	if err != nil {
		return nil, fmt.Errorf("open directory: %w", err)
	}
	return f, nil
}

func tryLock(lock *os.File) (bool, error) {
	err := unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB)
	if errors.Is(err, unix.EWOULDBLOCK) || errors.Is(err, unix.EINTR) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("lock directory: %w", err)
	}
	return true, nil
}

var (
	errConfigLinks       = errors.New("cannot replace a configuration with multiple hard links")
	errConfigPermissions = errors.New("cannot preserve configuration ownership or special permission bits")
	errConfigACL         = errors.New("cannot preserve configuration ACL")
)

func finishStage(tmp *os.File, target string, info fs.FileInfo, data []byte) error {
	// Check effective permissions while the staging file is still empty.
	// Applying mode bits alone could temporarily bypass a source deny ACL.
	if info != nil {
		if err := copyPermissions(tmp, target, info); err != nil {
			return errors.Join(err, tmp.Close())
		}
	}
	return writeAndClose(tmp, data)
}

func copyPermissions(tmp *os.File, target string, info fs.FileInfo) error {
	source, err := os.OpenFile(target, os.O_RDONLY|readFlags|unix.O_NOFOLLOW, 0) //nolint:gosec // recheck the resolved target's ACL on the original inode
	if err != nil {
		return fmt.Errorf("inspect source permissions: %w", err)
	}
	err = checkPermissions(tmp, source, info)
	return errors.Join(err, source.Close())
}

// Mode bits alone cannot represent ACLs or keep permissions tied to the same
// principals if replacement would change the file's owner or group.
func checkPermissions(tmp, source *os.File, info fs.FileInfo) error {
	current, err := source.Stat()
	if err != nil {
		return fmt.Errorf("stat configuration: %w", err)
	}
	if !unchanged(info, current) {
		return ErrConflict
	}
	staged, err := tmp.Stat()
	if err != nil {
		return fmt.Errorf("stat staging file: %w", err)
	}
	old, ok := current.Sys().(*syscall.Stat_t)
	fresh, valid := staged.Sys().(*syscall.Stat_t)
	if !ok || !valid || old.Uid != fresh.Uid || old.Gid != fresh.Gid || info.Mode() != info.Mode().Perm() {
		return errConfigPermissions
	}
	if old.Nlink != 1 || fresh.Nlink != 1 {
		return errConfigLinks
	}
	if err = tmp.Chmod(info.Mode().Perm()); err != nil {
		return fmt.Errorf("copy file mode: %w", err)
	}
	same, err := securefile.MatchingACL(source, tmp)
	if err != nil || !same {
		return errors.Join(errConfigACL, err)
	}
	return nil
}

func replaceFile(staged, target string, create bool) (bool, error) {
	var cleanup error
	if create {
		// Hard-link creation refuses a competing creator even after check.
		if err := os.Link(staged, target); err != nil {
			return false, fmt.Errorf("create configuration: %w", err)
		}
		cleanup = os.Remove(staged)
	} else if err := os.Rename(staged, target); err != nil {
		return false, fmt.Errorf("replace configuration: %w", err)
	}
	dir, err := openLock(target)
	if err != nil {
		return true, errors.Join(cleanup, err)
	}
	return true, errors.Join(cleanup, dir.Sync(), dir.Close())
}
