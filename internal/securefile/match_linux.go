package securefile

import (
	"errors"
	"fmt"
	"os"
	"runtime"

	"golang.org/x/sys/unix"
)

// MatchingACL rejects ACLs that cannot be reproduced by copying the mode.
func MatchingACL(source, staged *os.File) (bool, error) {
	for _, f := range []*os.File{source, staged} {
		for _, name := range []string{"system.posix_acl_access", "system.nfs4_acl"} {
			_, err := unix.Fgetxattr(int(f.Fd()), name, nil)
			runtime.KeepAlive(f)
			if err == nil {
				return false, nil
			}
			if !errors.Is(err, unix.ENODATA) && !errors.Is(err, unix.ENOTSUP) {
				return false, fmt.Errorf("inspect %s: %w", name, err)
			}
		}
	}
	return true, nil
}
