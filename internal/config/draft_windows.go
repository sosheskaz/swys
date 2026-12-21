package config

import (
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/sosheskaz/swys/internal/securefile"
)

// Protect editor-created replacement files and backups too. MkdirTemp on
// Windows inherits the parent directory's permissions without applying 0700.
func newDraftDir(parent string) (string, error) {
	descriptor, err := privateDraftDescriptor("OICI")
	if err != nil {
		return "", err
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

func privateDraftDescriptor(inheritance string) (*windows.SECURITY_DESCRIPTOR, error) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, fmt.Errorf("read current Windows user: %w", err)
	}
	sid := user.User.Sid.String()
	descriptor, err := windows.SecurityDescriptorFromString("O:" + sid + "D:P(A;" + inheritance + ";GA;;;" + sid + ")")
	if err != nil {
		return nil, fmt.Errorf("create owner-only draft descriptor: %w", err)
	}
	return descriptor, nil
}

func newDraftSeed(root *os.Root) (*os.File, error) {
	descriptor, err := privateDraftDescriptor("")
	if err != nil {
		return nil, err
	}
	name, err := windows.NewNTUnicodeString(configFileName)
	if err != nil {
		return nil, fmt.Errorf("encode configuration draft name: %w", err)
	}
	directory, err := root.Open(".")
	if err != nil {
		return nil, fmt.Errorf("open draft directory for seed creation: %w", err)
	}
	// The seed needs a protected DACL. os.Root.OpenFile cannot supply a
	// security descriptor when creating a file relative to its handle.
	attrs := windows.OBJECT_ATTRIBUTES{
		Length:             uint32(unsafe.Sizeof(windows.OBJECT_ATTRIBUTES{})),
		RootDirectory:      windows.Handle(directory.Fd()),
		ObjectName:         name,
		Attributes:         windows.OBJ_CASE_INSENSITIVE,
		SecurityDescriptor: descriptor,
	}
	var handle windows.Handle
	const options = windows.FILE_NON_DIRECTORY_FILE | windows.FILE_SYNCHRONOUS_IO_NONALERT | windows.FILE_OPEN_REPARSE_POINT
	err = windows.NtCreateFile(&handle, windows.FILE_GENERIC_WRITE, &attrs, &windows.IO_STATUS_BLOCK{},
		nil, windows.FILE_ATTRIBUTE_NORMAL, 0, windows.FILE_CREATE, options, 0, 0)
	runtime.KeepAlive(descriptor)
	closeErr := directory.Close()
	if err != nil {
		return nil, errors.Join(err, closeErr)
	}
	if closeErr != nil {
		return nil, errors.Join(closeErr, windows.CloseHandle(handle))
	}
	return os.NewFile(uintptr(handle), filepath.Join(root.Name(), configFileName)), nil
}

func checkDraftDir(root *os.Root, _ os.FileInfo) error {
	directory, err := root.Open(".")
	if err != nil {
		return fmt.Errorf("open private draft directory: %w", err)
	}
	descriptor, err := windows.GetSecurityInfo(windows.Handle(directory.Fd()), windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err := errors.Join(err, directory.Close()); err != nil {
		return fmt.Errorf("inspect draft directory permissions: %w", err)
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return fmt.Errorf("read current Windows user: %w", err)
	}
	return validateDraftDescriptor(descriptor, user.User.Sid)
}

func validateDraftDescriptor(descriptor *windows.SECURITY_DESCRIPTOR, sid *windows.SID) error {
	owner, _, err := descriptor.Owner()
	if err != nil {
		return fmt.Errorf("read draft directory owner: %w", err)
	}
	control, _, err := descriptor.Control()
	if err != nil {
		return fmt.Errorf("read draft directory security control: %w", err)
	}
	if owner == nil || !owner.Equals(sid) || control&windows.SE_DACL_PROTECTED == 0 {
		return securefile.ErrNotOwnerOnly
	}
	dacl, _, err := descriptor.DACL()
	if err != nil {
		return fmt.Errorf("read draft directory access list: %w", err)
	}
	if dacl == nil {
		return securefile.ErrNotOwnerOnly
	}
	// Verify who can access the directory and inherit access to backups.
	// Windows can normalize access entries when it applies a descriptor.
	var inheritance byte
	for index := range uint32(dacl.AceCount) {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, index, &ace); err != nil {
			return fmt.Errorf("read draft directory access entry: %w", err)
		}
		aceSID := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE || !aceSID.Equals(sid) {
			return securefile.ErrNotOwnerOnly
		}
		inheritance |= ace.Header.AceFlags
	}
	const inherit = windows.OBJECT_INHERIT_ACE | windows.CONTAINER_INHERIT_ACE
	if inheritance&inherit != inherit {
		return securefile.ErrNotOwnerOnly
	}
	return nil
}
