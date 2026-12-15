package securefile

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"unsafe"

	"golang.org/x/sys/unix"
)

// FreeBSD sys/unistd.h, sys/acl.h, sys/fcntl.h and sys/user.h.
const (
	freeBSDPathconfACLNFS4 = 64
	freeBSDACLTypeNFS4     = 4
	freeBSDFcntlKinfo      = 22
	freeBSDKinfoFileSize   = 1392
	freeBSDKinfoPipe       = 3
)

func checkFIFOAccess(file *os.File) (bool, error) {
	fd := file.Fd()
	defer runtime.KeepAlive(file)
	supported, err := unix.Fpathconf(int(fd), freeBSDPathconfACLNFS4)
	if errors.Is(err, unix.EINVAL) && freeBSDAnonymousPipe(fd) {
		// An anonymous pipe has no filesystem ACL or pathname permissions.
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("inspect FIFO ACL support: %w", err)
	}
	if supported == 0 {
		return true, nil
	}
	acl := freeBSDACL{maxCount: freeBSDMaxACLEntries}
	_, _, errno := unix.Syscall(unix.SYS___ACL_GET_FD, fd, freeBSDACLTypeNFS4, uintptr(unsafe.Pointer(&acl)))
	if errno != 0 {
		return false, fmt.Errorf("read FIFO NFSv4 ACL: %w", errno)
	}
	return true, acl.checkOwnerOnly()
}

func freeBSDAnonymousPipe(fd uintptr) bool {
	// F_KINFO requires the size of struct kinfo_file in its first word.
	// The kernel distinguishes an anonymous pipe from an unlinked FIFO.
	var info [freeBSDKinfoFileSize / 4]uint32
	info[0] = freeBSDKinfoFileSize
	_, _, errno := unix.Syscall(unix.SYS_FCNTL, fd, freeBSDFcntlKinfo, uintptr(unsafe.Pointer(&info[0])))
	return errno == 0 && info[1] == freeBSDKinfoPipe
}
