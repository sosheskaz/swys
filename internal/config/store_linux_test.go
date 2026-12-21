package config

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func TestUpdatePreservesInheritedLinuxACL(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "config.toml")
	setDefault := func(uid uint32) {
		t.Helper()
		// Linux uapi posix_acl_xattr.h v2. A named reader remains in the
		// inherited ACL even when mode 0600 masks its effective permissions.
		acl := binary.LittleEndian.AppendUint32(nil, 2)
		entry := func(tag, permissions uint16, id uint32) {
			acl = binary.LittleEndian.AppendUint16(acl, tag)
			acl = binary.LittleEndian.AppendUint16(acl, permissions)
			acl = binary.LittleEndian.AppendUint32(acl, id)
		}
		const noID = ^uint32(0)
		entry(1, 7, noID)  // owner
		entry(2, 4, uid)   // named user
		entry(4, 0, noID)  // owning group
		entry(16, 4, noID) // mask
		entry(32, 0, noID) // other
		require.NoError(t, unix.Setxattr(dir, "system.posix_acl_default", acl, 0))
	}
	access := func() []byte {
		t.Helper()
		var buf [128]byte
		n, err := unix.Getxattr(path, "system.posix_acl_access", buf[:])
		require.NoError(t, err)
		require.Positive(t, n)
		return buf[:n]
	}
	write := func(data string) error {
		return Update(t.Context(), path, true, func([]byte) ([]byte, error) { return []byte(data), nil })
	}

	setDefault(10001)
	require.NoError(t, write("a = 1"))
	original := access()
	require.NoError(t, write("a = 2"))
	require.Equal(t, original, access())

	setDefault(10002)
	before, err := os.Stat(path)
	require.NoError(t, err)
	require.ErrorIs(t, write("a = 3"), errConfigACL)
	after, err := os.Stat(path)
	require.NoError(t, err)
	require.True(t, os.SameFile(before, after))
	require.Equal(t, original, access())
	data, err := Read(path)
	require.NoError(t, err)
	require.Equal(t, "a = 2", string(data))
}
