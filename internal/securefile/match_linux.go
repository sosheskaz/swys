package securefile

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"runtime"

	"golang.org/x/sys/unix"
)

// MatchingACL permits inherited ACLs only when the empty staging file has
// exactly the same entries as the source. Equal mode bits alone are insufficient.
func MatchingACL(source, staged *os.File) (bool, error) {
	for _, name := range []string{"system.posix_acl_access", "system.nfs4_acl", "system.nfs4_dacl", "system.nfs4_sacl"} {
		original, err := readACL(source, name)
		if err != nil {
			return false, err
		}
		replacement, err := readACL(staged, name)
		if err != nil {
			return false, err
		}
		if (original == nil) != (replacement == nil) || !bytes.Equal(original, replacement) {
			return false, nil
		}
	}
	return true, nil
}

func readACL(f *os.File, name string) ([]byte, error) {
	defer runtime.KeepAlive(f)
	fd := int(f.Fd())
	size, err := unix.Fgetxattr(fd, name, nil)
	if errors.Is(err, unix.ENODATA) || errors.Is(err, unix.ENOTSUP) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("inspect %s: %w", name, err)
	}
	// Linux limits xattr values to 64 KiB. A size query alone may report
	// a larger server-side ACL that cannot be fetched through this interface.
	if size > 64<<10 {
		return nil, fmt.Errorf("inspect %s: %w", name, unix.E2BIG)
	}
	data := make([]byte, size)
	n, err := unix.Fgetxattr(fd, name, data)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", name, err)
	}
	if n != size {
		return nil, fmt.Errorf("size of %s changed during inspection: %w", name, unix.ERANGE)
	}
	return data, nil
}
