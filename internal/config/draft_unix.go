//go:build !windows

package config

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"syscall"

	"github.com/sosheskaz/swys/internal/securefile"
)

func newDraftDir(parent string) (string, error) {
	info, err := os.Stat(parent)
	if err != nil {
		return "", fmt.Errorf("inspect temporary directory: %w", err)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	// A writable directory without the sticky bit lets another account
	// rename our draft directory, even though its contents are private.
	if !ok || (stat.Uid != 0 && int(stat.Uid) != os.Geteuid()) || (info.Mode()&0o022 != 0 && info.Mode()&os.ModeSticky == 0) {
		return "", fmt.Errorf("temporary directory %s permits replacing private drafts: %w", parent, securefile.ErrNotOwnerOnly)
	}
	dir, err := os.MkdirTemp(parent, "swys-edit-")
	if err != nil {
		return "", fmt.Errorf("create temporary directory: %w", err)
	}
	return dir, nil
}

func newDraftSeed(root *os.Root) (*os.File, error) {
	return root.OpenFile(configFileName, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) //nolint:wrapcheck // caller annotates file creation
}

func checkDraftDir(root *os.Root, info os.FileInfo) error {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || int(stat.Uid) != os.Geteuid() || info.Mode()&0o077 != 0 {
		return securefile.ErrNotOwnerOnly
	}
	if runtime.GOOS == "darwin" {
		// Darwin's ACLs can grant access despite 0700. Even if the seed
		// file has no ACL, an editor's backups could inherit those grants.
		handle, openErr := root.Open(".")
		if openErr != nil {
			return fmt.Errorf("open private draft directory: %w", openErr)
		}
		// On Darwin MatchingACL rejects any extended ACL on either file.
		private, aclErr := securefile.MatchingACL(handle, handle)
		if err := errors.Join(aclErr, handle.Close()); err != nil || !private {
			return errors.Join(securefile.ErrNotOwnerOnly, err)
		}
	}
	return nil
}
