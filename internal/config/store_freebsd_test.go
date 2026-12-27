package config

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func TestUpdateAfterUFSLinkCleanup(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	var fs unix.Statfs_t
	require.NoError(t, unix.Statfs(dir, &fs))
	if unix.ByteSliceToString(fs.Fstypename[:]) != "ufs" || fs.Flags&unix.MNT_SOFTDEP == 0 {
		t.Skip("requires UFS soft updates")
	}
	path := filepath.Join(dir, "config.toml")
	require.NoError(t, os.WriteFile(path, []byte("a = 1"), 0o600))
	err := (Writer{}).update(t.Context(), path, false, true, func(old snapshot) ([]byte, error) {
		// Model the ctime advance after link-count maintenance without
		// depending on when UFS runs its background work.
		stat, ok := old.info.Sys().(*syscall.Stat_t)
		require.True(t, ok)
		stat.Ctimespec.Sec--
		return []byte("a = 2"), nil
	})
	require.NoError(t, err)
	data, err := Read(path)
	require.NoError(t, err)
	require.Equal(t, "a = 2", string(data))
}

func TestFreeBSDConfigurationACLConflict(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "config.toml")
	require.NoError(t, os.WriteFile(path, []byte("a = 1"), 0o600))
	var fs unix.Statfs_t
	require.NoError(t, unix.Statfs(path, &fs))
	if fs.Flags&unix.MNT_NFS4ACLS == 0 || fs.Flags&unix.MNT_SOFTDEP == 0 {
		t.Skip("requires NFSv4 ACLs")
	}
	target, err := filepath.EvalSymlinks(path)
	require.NoError(t, err)
	old, err := readFile(path, true)
	require.NoError(t, err)
	entry := "user:" + strconv.Itoa(os.Geteuid()) + ":read_data::allow"
	output, err := exec.CommandContext(t.Context(), "/bin/setfacl", "-a", "0", entry, path).CombinedOutput()
	require.NoError(t, err, "%s", output)
	now, err := os.Stat(path)
	require.NoError(t, err)
	require.True(t, os.SameFile(old.info, now))
	require.Equal(t, old.info.Mode(), now.Mode())
	require.Equal(t, old.info.ModTime(), now.ModTime())
	// Even if both changes share a timestamp, the new ACL must survive.
	before, ok := old.info.Sys().(*syscall.Stat_t)
	require.True(t, ok)
	after, ok := now.Sys().(*syscall.Stat_t)
	require.True(t, ok)
	before.Ctimespec = after.Ctimespec
	require.ErrorIs(t, old.check(path, target, old.info), ErrConflict)
}
