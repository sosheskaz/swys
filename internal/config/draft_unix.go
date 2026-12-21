//go:build !windows

package config

import (
	"errors"
	"fmt"
	"os"
	"runtime"

	"github.com/sosheskaz/swys/internal/securefile"
)

func newDraftDir(parent string) (string, error) {
	dir, err := os.MkdirTemp(parent, "swys-edit-")
	if err != nil {
		return "", fmt.Errorf("create temporary directory: %w", err)
	}
	if runtime.GOOS == "darwin" {
		// Darwin's ACLs can grant access despite 0700. Even if the seed
		// file has no ACL, an editor's backups could inherit those grants.
		handle, openErr := os.Open(dir) //nolint:gosec // freshly created private draft directory
		if openErr != nil {
			return "", errors.Join(openErr, os.Remove(dir))
		}
		// On Darwin MatchingACL rejects any extended ACL on either file.
		private, aclErr := securefile.MatchingACL(handle, handle)
		if err := errors.Join(aclErr, handle.Close()); err != nil || !private {
			return "", errors.Join(securefile.ErrNotOwnerOnly, err, os.Remove(dir))
		}
	}
	return dir, nil
}
