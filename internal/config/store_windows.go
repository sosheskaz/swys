//go:build windows

package config

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
)

const (
	readFlags    = 0
	lockFileName = ".swys-config.lock"
)

func reservedLock(name string) bool {
	return strings.EqualFold(strings.TrimRight(name, ". "), lockFileName)
}

// A stable sidecar keeps later writers on the same lock after replacement.
// Never unlink it, since a waiter may already have opened it.
func openLock(target string) (*os.File, error) {
	if reservedLock(filepath.Base(target)) {
		return nil, fmt.Errorf("reserved lock path %s: %w", target, fs.ErrInvalid)
	}
	name := filepath.Join(filepath.Dir(target), lockFileName)
	ptr, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return nil, fmt.Errorf("encode lock path: %w", err)
	}
	// Keep the directory entry stable and never create a dangling link's target.
	handle, err := windows.CreateFile(ptr, windows.GENERIC_READ|windows.GENERIC_WRITE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_ALWAYS, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, fmt.Errorf("open lock file: %w", err)
	}
	file := os.NewFile(uintptr(handle), name)
	if err := checkLock(file); err != nil {
		return nil, errors.Join(err, file.Close())
	}
	return file, nil
}

func tryLock(lock *os.File) (bool, error) {
	const flags = windows.LOCKFILE_EXCLUSIVE_LOCK | windows.LOCKFILE_FAIL_IMMEDIATELY
	err := windows.LockFileEx(windows.Handle(lock.Fd()), flags, 0, 1, 0, &windows.Overlapped{})
	if errors.Is(err, windows.ERROR_LOCK_VIOLATION) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("lock file: %w", err)
	}
	return true, nil
}

func finishStage(tmp *os.File, target string, info fs.FileInfo, data []byte) error {
	if err := writeAndClose(tmp, data); err != nil {
		return err
	}
	if info == nil {
		return nil
	}
	staged := tmp.Name()
	descriptor, err := windows.GetNamedSecurityInfo(target, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("get configuration security descriptor: %w", err)
	}
	dacl, _, err := descriptor.DACL()
	if err != nil {
		return fmt.Errorf("get configuration DACL: %w", err)
	}
	control, _, err := descriptor.Control()
	if err != nil {
		return fmt.Errorf("get configuration security control: %w", err)
	}
	flags := windows.SECURITY_INFORMATION(windows.DACL_SECURITY_INFORMATION | windows.UNPROTECTED_DACL_SECURITY_INFORMATION)
	if control&windows.SE_DACL_PROTECTED != 0 {
		flags = windows.DACL_SECURITY_INFORMATION | windows.PROTECTED_DACL_SECURITY_INFORMATION
	}
	if err = windows.SetNamedSecurityInfo(staged, windows.SE_FILE_OBJECT, flags, nil, nil, dacl, nil); err != nil {
		return fmt.Errorf("set configuration DACL: %w", err)
	}
	return nil
}

func replaceFile(staged, target string, create bool) (bool, error) {
	from, err := windows.UTF16PtrFromString(staged)
	if err != nil {
		return false, fmt.Errorf("encode staging path: %w", err)
	}
	to, err := windows.UTF16PtrFromString(target)
	if err != nil {
		return false, fmt.Errorf("encode destination path: %w", err)
	}
	flags := uint32(windows.MOVEFILE_WRITE_THROUGH)
	if !create {
		flags |= windows.MOVEFILE_REPLACE_EXISTING
	}
	if err = windows.MoveFileEx(from, to, flags); err != nil {
		return false, fmt.Errorf("replace configuration: %w", err)
	}
	return true, nil
}

// Windows os.FileInfo does not expose a Unix metadata change time.
func sameMetadata(_, _ fs.FileInfo) bool { return true }

func privateLock(info fs.FileInfo) bool {
	return info.Mode().IsRegular() && info.Size() == 0
}
