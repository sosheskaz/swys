//go:build !windows

package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/sosheskaz/swys/internal/securefile"
)

const readFlags = unix.O_NONBLOCK | unix.O_NOCTTY

var (
	errConfigLinks       = errors.New("cannot replace a configuration with multiple hard links")
	errConfigPermissions = errors.New("cannot preserve configuration ownership or special permission bits")
	errConfigACL         = errors.New("cannot preserve configuration ACL")
)

func finishStage(tmp *os.File, target string, snap snapshot, data []byte) error {
	// Check effective permissions while the staging file is still empty.
	// Applying mode bits alone could temporarily bypass a source deny ACL.
	if snap.info != nil {
		if err := copyPermissions(tmp, target, snap); err != nil {
			return errors.Join(err, tmp.Close())
		}
	}
	return writeAndClose(tmp, data)
}

func copyPermissions(tmp *os.File, target string, snap snapshot) error {
	source, err := os.OpenFile(target, os.O_RDONLY|readFlags|unix.O_NOFOLLOW, 0) //nolint:gosec // recheck the resolved target's ACL on the original inode
	if err != nil {
		return fmt.Errorf("inspect source permissions: %w", err)
	}
	err = checkPermissions(tmp, source, snap)
	return errors.Join(err, source.Close())
}

// Mode bits alone cannot represent ACLs or keep permissions tied to the same
// principals if replacement would change the file's owner or group.
func checkPermissions(tmp, source *os.File, snap snapshot) error {
	current, err := source.Stat()
	if err != nil {
		return fmt.Errorf("stat configuration: %w", err)
	}
	access, err := inspectAccess(source)
	if err != nil {
		return err
	}
	info := snap.info
	if !snap.matches(current, access) {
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
	dir, err := os.OpenFile(filepath.Dir(target), os.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return true, errors.Join(cleanup, err)
	}
	return true, errors.Join(cleanup, dir.Sync(), dir.Close())
}
