package config

import (
	"crypto/rand"
	"fmt"
	"path/filepath"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Protect editor-created replacement files and backups too. MkdirTemp on
// Windows inherits the parent directory's permissions without applying 0700.
func newDraftDir(parent string) (string, error) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return "", fmt.Errorf("read current Windows user: %w", err)
	}
	sid := user.User.Sid.String()
	descriptor, err := windows.SecurityDescriptorFromString("O:" + sid + "D:P(A;OICI;GA;;;" + sid + ")")
	if err != nil {
		return "", fmt.Errorf("create owner-only directory descriptor: %w", err)
	}
	dir := filepath.Join(parent, "swys-edit-"+rand.Text())
	name, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return "", fmt.Errorf("encode draft directory path: %w", err)
	}
	attributes := windows.SecurityAttributes{
		Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		SecurityDescriptor: descriptor,
	}
	err = windows.CreateDirectory(name, &attributes)
	runtime.KeepAlive(descriptor)
	if err != nil {
		return "", fmt.Errorf("create temporary directory: %w", err)
	}
	return dir, nil
}
