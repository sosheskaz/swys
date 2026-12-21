//go:build aix || darwin || dragonfly || freebsd || linux || netbsd || openbsd || solaris

package cmd

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sosheskaz/swys/cmd/internal/cli/commandio"
	httpcmd "github.com/sosheskaz/swys/cmd/internal/commands/http"
	"github.com/sosheskaz/swys/internal/securefile"
)

func TestSensitiveOutputRequiresOwnerOnlyFIFO(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "output.fifo")
	require.NoError(t, syscall.Mkfifo(path, 0o600))
	require.NoError(t, os.Chmod(path, 0o640))
	peer, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, peer.Close()) })

	_, err = executeRoot(t, "aes", "keygen", "--output", path)
	require.ErrorIs(t, err, securefile.ErrNotOwnerOnly)
	info, err := peer.Stat()
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o640), info.Mode().Perm())
}

func TestFIFOInputPreparationPreservesOutput(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		wantErr     error
		name        string
		fieldPrefix string
		args        []string
		deadline    bool
		writer      bool
	}{
		{
			name: "deadline opening AES key", args: []string{"aes", "encrypt", "payload", "--key"},
			deadline: true, wantErr: context.DeadlineExceeded,
		},
		{
			name: "deadline reading AES key", args: []string{"aes", "encrypt", "payload", "--key"},
			deadline: true, writer: true, wantErr: context.DeadlineExceeded,
		},
		{
			name: "deadline opening gRPC protoset", args: []string{"grpc", "127.0.0.1:1", "--timeout", "100ms", "--protoset"},
			wantErr: context.DeadlineExceeded,
		},
		{
			name: "deadline reading gRPC protoset", args: []string{"grpc", "127.0.0.1:1", "--timeout", "100ms", "--protoset"},
			writer: true, wantErr: context.DeadlineExceeded,
		},
		{
			name: "multipart needs a regular file", args: []string{"http", "http://127.0.0.1:1", "--file"},
			fieldPrefix: "part=", wantErr: httpcmd.ErrInvalidFlags,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			fifo, output := filepath.Join(dir, "source.fifo"), filepath.Join(dir, "output")
			require.NoError(t, syscall.Mkfifo(fifo, 0o600))
			require.NoError(t, os.WriteFile(output, []byte("preserve"), 0o600))
			openPeer := func() *os.File {
				t.Helper()
				peer, err := os.OpenFile(fifo, os.O_RDWR|syscall.O_NONBLOCK, 0)
				require.NoError(t, err)
				return peer
			}
			var peer *os.File
			if test.writer {
				peer = openPeer()
			}
			// Wake any abandoned open and let any blocked read observe EOF.
			release := sync.OnceFunc(func() {
				if peer == nil {
					peer = openPeer()
				}
				require.NoError(t, peer.Close())
			})
			t.Cleanup(release)
			ctx := t.Context()
			if test.deadline {
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, 100*time.Millisecond)
				defer cancel()
			}
			root := NewCommandWithoutConfig()
			root.SetContext(ctx)
			done := make(chan error, 1)
			go func() {
				_, err := executeRootCommand(t, root, append(test.args, test.fieldPrefix+fifo, "--output", output)...)
				done <- err
			}()
			select {
			case err := <-done:
				require.ErrorIs(t, err, test.wantErr)
			case <-time.After(2 * time.Second):
				// Release a blocking open or read before reporting the regression.
				release()
				select {
				case <-done: //nolint:errcheck // only join the released command
				case <-time.After(2 * time.Second):
					t.Fatal("command did not finish after releasing the FIFO")
				}
				t.Fatal("file preparation waited for the FIFO writer")
			}
			data, err := os.ReadFile(output)
			require.NoError(t, err)
			assert.Equal(t, "preserve", string(data))
		})
	}
}

func TestFIFOOutputStreamsDirectly(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "output.fifo")
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Fatal(err)
	}

	type readResult struct {
		err  error
		data []byte
	}
	result := make(chan readResult, 1)
	go func() {
		data, err := os.ReadFile(path)
		result <- readResult{data: data, err: err}
	}()

	if _, err := executeRoot(t, "aes", "keygen", "--output", path); err != nil {
		t.Fatal(err)
	}
	select {
	case read := <-result:
		if read.err != nil {
			t.Fatal(read.err)
		}
		if len(read.data) != 32 {
			t.Fatalf("FIFO output length = %d, want 32", len(read.data))
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out reading FIFO output")
	}

	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode()&os.ModeNamedPipe == 0 {
		t.Fatalf("output mode = %v, want named pipe", info.Mode())
	}
}

// TestOutputModeWithFIFORejectsBeforeWriting pins that --mode errors on a
// non-regular sink rather than silently ignoring it: swys never opens the
// FIFO in this case, so no reader goroutine is needed to unblock the write.
func TestOutputModeWithFIFORejectsBeforeWriting(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "output.fifo")
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Fatal(err)
	}

	_, err := executeRoot(t, "cert", "keygen", "--output", path, "--mode", "0640")
	if !errors.Is(err, commandio.ErrModeRequiresRegularOutput) {
		t.Fatalf("error = %v, want --mode-requires-regular-output", err)
	}

	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode()&os.ModeNamedPipe == 0 {
		t.Fatalf("output mode = %v, want unchanged named pipe", info.Mode())
	}
}

// TestSymlinkToFIFOOutputStreamsDirectly pins --output paths like /dev/stdout
// or /dev/fd/N (process substitution), which are symlinks to non-regular files
// on Darwin and Linux.
func TestSymlinkToFIFOOutputStreamsDirectly(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	fifoPath := filepath.Join(dir, "output.fifo")
	linkPath := filepath.Join(dir, "output.link")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(fifoPath, linkPath); err != nil {
		t.Skipf("create symlink: %v", err)
	}

	type readResult struct {
		err  error
		data []byte
	}
	result := make(chan readResult, 1)
	go func() {
		data, err := os.ReadFile(fifoPath)
		result <- readResult{data: data, err: err}
	}()

	if _, err := executeRoot(t, "aes", "keygen", "--output", linkPath); err != nil {
		t.Fatal(err)
	}
	select {
	case read := <-result:
		if read.err != nil {
			t.Fatal(read.err)
		}
		if len(read.data) != 32 {
			t.Fatalf("FIFO output length = %d, want 32", len(read.data))
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out reading FIFO output")
	}

	info, err := os.Lstat(linkPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("link mode = %v, want unchanged symlink", info.Mode())
	}
}
