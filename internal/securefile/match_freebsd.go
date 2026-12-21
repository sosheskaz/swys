package securefile

import (
	"fmt"
	"os"
	"runtime"
	"unsafe"

	"golang.org/x/sys/unix"
)

// MatchingACL compares actual access entries after the staged file's mode is
// set. NFSv4 filesystems return an ACL even for a file with ordinary mode bits.
func MatchingACL(source, staged *os.File) (bool, error) {
	defer runtime.KeepAlive(source)
	defer runtime.KeepAlive(staged)
	// FreeBSD sys/unistd.h (_PC_ACL_EXTENDED) and sys/acl.h (ACL_TYPE_ACCESS).
	const pathconfExtended, access = 59, 2
	for _, kind := range []struct {
		feature int
		typ     uintptr
	}{{freeBSDPathconfACLNFS4, freeBSDACLTypeNFS4}, {pathconfExtended, access}} {
		supported, err := unix.Fpathconf(int(source.Fd()), kind.feature)
		if err != nil {
			return false, fmt.Errorf("inspect ACL support: %w", err)
		}
		if supported == 0 {
			continue
		}
		var a, b freeBSDACL
		if err := a.read(source.Fd(), kind.typ); err != nil {
			return false, err
		}
		if err := b.read(staged.Fd(), kind.typ); err != nil {
			return false, err
		}
		return a.sameEntries(&b), nil
	}
	return true, nil
}

func (acl *freeBSDACL) read(fd, typ uintptr) error {
	acl.maxCount = freeBSDMaxACLEntries
	_, _, errno := unix.Syscall(unix.SYS___ACL_GET_FD, fd, typ, uintptr(unsafe.Pointer(acl)))
	if errno != 0 {
		return fmt.Errorf("read file ACL: %w", errno)
	}
	return nil
}
