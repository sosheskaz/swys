//go:build unix

package http

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

var errHTTPFIFOReadCanceled = errors.New("HTTP FIFO read canceled")

func TestHTTPFileBodyReadCancellationClosesFIFO(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "body.fifo")
	require.NoError(t, syscall.Mkfifo(path, 0o600))

	ctx, cancel := context.WithCancelCause(t.Context())
	t.Cleanup(func() { cancel(nil) })
	type openedBody struct {
		body *httpBody
		err  error
	}
	bodyReady := make(chan openedBody, 1)
	go func() {
		body, err := httpSourceBody(ctx, path, nil, func(reader io.Reader) io.Reader { return reader }, true)
		bodyReady <- openedBody{body: body, err: err}
	}()

	type openedFile struct {
		file *os.File
		err  error
	}
	writerReady := make(chan openedFile, 1)
	go func() {
		writer, err := os.OpenFile(path, os.O_WRONLY, 0)
		writerReady <- openedFile{file: writer, err: err}
	}()

	var body *httpBody
	select {
	case result := <-bodyReady:
		if result.err != nil {
			t.Fatalf("open FIFO body: %v", result.err)
		}
		body = result.body
	case <-time.After(5 * time.Second):
		t.Fatal("HTTP body did not open the FIFO")
	}
	var writer *os.File
	select {
	case result := <-writerReady:
		if result.err != nil {
			t.Fatalf("open FIFO writer: %v", result.err)
		}
		writer = result.file
	case <-time.After(5 * time.Second):
		t.Fatal("FIFO writer did not open")
	}
	t.Cleanup(func() {
		if writer != nil {
			_ = writer.Close() //nolint:errcheck // test cleanup is best effort
		}
		if body != nil {
			_ = body.Close() //nolint:errcheck // test cleanup is best effort
		}
	})

	if _, err := writer.Write([]byte{'x'}); err != nil {
		t.Fatalf("seed FIFO body: %v", err)
	}
	buffer := make([]byte, 1)
	if n, err := body.Read(buffer); n != 1 || err != nil || buffer[0] != 'x' {
		t.Fatalf("initial FIFO Read = (%q, %v), want (x, nil)", buffer[:n], err)
	}

	type readResult struct {
		err error
		n   int
	}
	readStarted := make(chan struct{})
	readDone := make(chan readResult, 1)
	go func() {
		close(readStarted)
		n, err := body.Read(make([]byte, 1))
		readDone <- readResult{n: n, err: err}
	}()
	<-readStarted

	cancel(errHTTPFIFOReadCanceled)
	timer := time.NewTimer(2 * time.Second)
	defer timer.Stop()
	var result readResult
	timedOut := false
	select {
	case result = <-readDone:
	case <-timer.C:
		timedOut = true
	}

	// Release and join a reader that lacks cancellation support before failing.
	if timedOut {
		closeErr := writer.Close()
		writer = nil
		select {
		case <-readDone:
		case <-time.After(5 * time.Second):
			t.Fatal("FIFO reader remained blocked after cleanup")
		}
		require.NoError(t, closeErr, "close FIFO writer during cleanup")
		t.Fatal("FIFO read stayed blocked after context cancellation")
	}

	if result.n != 0 || !errors.Is(result.err, errHTTPFIFOReadCanceled) {
		t.Fatalf("canceled FIFO Read = (%d, %v), want (0, cancellation cause)", result.n, result.err)
	}
}

func TestOpenHTTPUploadChecksTheOpenedFile(t *testing.T) {
	t.Parallel()
	t.Run("rejects a FIFO without waiting for a writer", func(t *testing.T) {
		t.Parallel()
		// A FIFO that replaced a regular file after Stat reaches this open.
		path := filepath.Join(t.TempDir(), "swapped.fifo")
		require.NoError(t, syscall.Mkfifo(path, 0o600))
		type opened struct {
			file *os.File
			err  error
		}
		result := make(chan opened, 1)
		go func() {
			file, err := openRegularHTTPUpload(path)
			result <- opened{file: file, err: err}
		}()
		closeOpened := func(got opened) {
			if got.file != nil {
				assert.NoError(t, got.file.Close())
			}
		}
		select {
		case got := <-result:
			closeOpened(got)
			require.ErrorIs(t, got.err, ErrInvalidFlags)
		case <-time.After(2 * time.Second):
			// Release the blocked open and close whatever it returns before failing.
			peer, err := os.OpenFile(path, os.O_RDWR|syscall.O_NONBLOCK, 0)
			require.NoError(t, err)
			select {
			case got := <-result:
				closeOpened(got)
			case <-time.After(2 * time.Second):
				t.Error("upload open stayed blocked after releasing the FIFO")
			}
			assert.NoError(t, peer.Close())
			t.Fatal("upload open waited for a FIFO writer")
		}
	})
	t.Run("restores blocking reads", func(t *testing.T) {
		t.Parallel()
		path := filepath.Join(t.TempDir(), "upload.bin")
		require.NoError(t, os.WriteFile(path, []byte("payload"), 0o600))
		file, err := openRegularHTTPUpload(path)
		require.NoError(t, err)
		t.Cleanup(func() { assert.NoError(t, file.Close()) })
		raw, err := file.SyscallConn()
		require.NoError(t, err)
		var flags int
		var flagsErr error
		require.NoError(t, raw.Control(func(fd uintptr) { flags, flagsErr = unix.FcntlInt(fd, unix.F_GETFL, 0) }))
		require.NoError(t, flagsErr)
		assert.Zero(t, flags&unix.O_NONBLOCK, "upload descriptor is still nonblocking")
	})
	t.Run("names the upload when the open is canceled", func(t *testing.T) {
		t.Parallel()
		path := filepath.Join(t.TempDir(), "upload.bin")
		require.NoError(t, os.WriteFile(path, nil, 0o600))
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		file, err := openHTTPUpload(ctx, path)
		assert.Nil(t, file)
		require.ErrorIs(t, err, context.Canceled)
		assert.ErrorContains(t, err, path)
	})
}
