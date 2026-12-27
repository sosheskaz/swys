package config

import (
	"fmt"
	"io/fs"
	"os"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/sosheskaz/swys/internal/securefile"
)

type accessSnapshot struct {
	acl         securefile.AccessACL
	softUpdates bool
}

func inspectAccess(f *os.File) (accessSnapshot, error) {
	var stat unix.Statfs_t
	if err := unix.Fstatfs(int(f.Fd()), &stat); err != nil {
		return accessSnapshot{}, fmt.Errorf("inspect configuration filesystem: %w", err)
	}
	if stat.Flags&unix.MNT_SOFTDEP == 0 || unix.ByteSliceToString(stat.Fstypename[:]) != "ufs" {
		return accessSnapshot{}, nil
	}
	acl, err := securefile.ReadAccessACL(f)
	if err != nil {
		return accessSnapshot{}, fmt.Errorf("inspect configuration ACL: %w", err)
	}
	return accessSnapshot{acl: acl, softUpdates: true}, nil
}

func (old snapshot) matches(info fs.FileInfo, access accessSnapshot) bool {
	if !old.access.softUpdates || !access.softUpdates {
		return old.access.softUpdates == access.softUpdates && unchanged(old.info, info)
	}
	// UFS can advance ctime after a completed unlink or rename during delayed
	// link-count maintenance. Check the actual permissions instead.
	a, ok := old.info.Sys().(*syscall.Stat_t)
	b, valid := info.Sys().(*syscall.Stat_t)
	return ok && valid && sameFileState(old.info, info) &&
		a.Uid == b.Uid && a.Gid == b.Gid && a.Flags == b.Flags && a.Nlink == b.Nlink &&
		a.Gen == b.Gen && a.Birthtimespec == b.Birthtimespec && old.access.acl.Equal(access.acl)
}
