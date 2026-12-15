package securefile

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func TestFreeBSDFIFOAccessRecognizesAnonymousPipe(t *testing.T) {
	t.Parallel()
	reader, writer, err := os.Pipe()
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, reader.Close()) })
	t.Cleanup(func() { assert.NoError(t, writer.Close()) })
	enforceMode, err := validateUnixOwnerOnly(writer)
	require.NoError(t, err)
	assert.False(t, enforceMode)
}

func TestFreeBSDFIFOAccessOnNFSv4ACLFilesystem(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "private.fifo")
	require.NoError(t, unix.Mkfifo(path, 0o600))
	peer, err := os.OpenFile(path, os.O_RDONLY|unix.O_NONBLOCK, 0)
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, peer.Close()) })
	secure, err := OpenOrCreateOwnerOnly(path)
	require.NoError(t, err)
	require.NoError(t, secure.Close())
	supported, err := unix.Fpathconf(int(peer.Fd()), freeBSDPathconfACLNFS4)
	require.NoError(t, err)
	if supported == 0 {
		t.Skip("temporary filesystem uses mode bits or POSIX ACLs")
	}

	// A named ACL entry for the test user exercises the kernel format
	// without granting another account access to this fixture.
	entry := "user:" + strconv.Itoa(os.Geteuid()) + ":read_data::allow"
	output, err := exec.CommandContext(t.Context(), "/bin/setfacl", "-a", "0", entry, path).CombinedOutput()
	require.NoError(t, err, "%s", output)
	info, err := peer.Stat()
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o600), info.Mode().Perm())
	refused, err := OpenOrCreateOwnerOnly(path)
	if refused != nil {
		require.NoError(t, refused.Close())
	}
	require.ErrorIs(t, err, ErrNotOwnerOnly)
}
