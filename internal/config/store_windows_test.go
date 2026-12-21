package config

import (
	"io/fs"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/windows"
)

func TestUpdateRejectsLockPathAsTarget(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), ".SWYS-Config.Lock")
	err := Update(t.Context(), path, false, func([]byte) ([]byte, error) {
		t.Fatal("lock file was used as the configuration")
		return nil, nil
	})
	require.ErrorIs(t, err, fs.ErrInvalid)
	require.NoFileExists(t, path)
}

func TestWindowsWriterLockCreatesUserOwnedPrivateSidecar(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	require.NoError(t, Update(t.Context(), filepath.Join(dir, "config.toml"), true, func([]byte) ([]byte, error) {
		return []byte("a = 1\n"), nil
	}))
	lock := filepath.Join(dir, lockFileName)
	sd, err := windows.GetNamedSecurityInfo(lock, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	require.NoError(t, err)
	owner, _, err := sd.Owner()
	require.NoError(t, err)
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	require.NoError(t, err)
	require.NotNil(t, owner)
	require.True(t, owner.Equals(user.User.Sid))
	control, _, err := sd.Control()
	require.NoError(t, err)
	require.NotZero(t, control&windows.SE_DACL_PROTECTED, "sidecar must not inherit permissions from its directory")
	dacl, _, err := sd.DACL()
	require.NoError(t, err)
	require.NotNil(t, dacl)
	require.EqualValues(t, 1, dacl.AceCount)
}

func TestWindowsWriterLockRejectsOtherOwner(t *testing.T) {
	t.Parallel()
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	require.NoError(t, err)
	// Use a syntactically valid descriptor without needing permission to
	// assign a different owner's SID to a real file.
	sd, err := windows.SecurityDescriptorFromString("O:WDD:P(A;;GA;;;" + user.User.Sid.String() + ")")
	require.NoError(t, err)
	require.ErrorIs(t, validateLockOwner(sd, user.User.Sid), fs.ErrInvalid)
}
