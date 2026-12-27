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
	a, err := ReadAccessACL(source)
	if err != nil {
		return false, err
	}
	b, err := ReadAccessACL(staged)
	return err == nil && a.Equal(b), err
}

// AccessACL records the ACL type and entries for one open file.
type AccessACL struct {
	acl  *freeBSDACL
	kind uintptr
}

// Equal compares access entries in order, including inheritance flags.
func (a AccessACL) Equal(b AccessACL) bool {
	return a.kind == b.kind && (a.kind == 0 || a.acl.sameEntries(b.acl))
}

// ReadAccessACL reads the active ACL or returns the zero value on filesystems without ACLs.
func ReadAccessACL(source *os.File) (AccessACL, error) {
	defer runtime.KeepAlive(source)
	// FreeBSD sys/unistd.h (_PC_ACL_EXTENDED) and sys/acl.h (ACL_TYPE_ACCESS).
	const pathconfExtended, access = 59, 2
	for _, kind := range []struct {
		feature int
		typ     uintptr
	}{{freeBSDPathconfACLNFS4, freeBSDACLTypeNFS4}, {pathconfExtended, access}} {
		supported, err := unix.Fpathconf(int(source.Fd()), kind.feature)
		if err != nil {
			return AccessACL{}, fmt.Errorf("inspect ACL support: %w", err)
		}
		if supported == 0 {
			continue
		}
		var a freeBSDACL
		if err := a.read(source.Fd(), kind.typ); err != nil {
			return AccessACL{}, err
		}
		return AccessACL{acl: &a, kind: kind.typ}, nil
	}
	return AccessACL{}, nil
}

func (acl *freeBSDACL) read(fd, typ uintptr) error {
	acl.maxCount = freeBSDMaxACLEntries
	_, _, errno := unix.Syscall(unix.SYS___ACL_GET_FD, fd, typ, uintptr(unsafe.Pointer(acl)))
	if errno != 0 {
		return fmt.Errorf("read file ACL: %w", errno)
	}
	return nil
}
