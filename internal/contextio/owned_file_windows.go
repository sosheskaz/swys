//go:build windows

package contextio

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
)

func newOwnedFilePlatformReader(
	_ context.Context,
	file *os.File,
	mode os.FileMode,
	done <-chan struct{},
) (io.Reader, func() error, error) {
	if mode&os.ModeNamedPipe == 0 {
		return file, nil, nil
	}
	raw, err := file.SyscallConn()
	if err != nil {
		return nil, nil, fmt.Errorf("access pipe handle: %w", err)
	}
	reader := &windowsPipeReader{reader: file, raw: raw, done: done}
	return reader, reader.stop, nil
}

type windowsPipeReader struct {
	reader io.Reader
	raw    syscall.RawConn
	done   <-chan struct{}
	mu     sync.Mutex
}

func (reader *windowsPipeReader) Read(buffer []byte) (int, error) {
	// Keep new callers out of the queue while stop waits for the active read.
	select {
	case <-reader.done:
		return 0, os.ErrClosed
	default:
	}
	reader.mu.Lock()
	defer reader.mu.Unlock()
	select {
	case <-reader.done:
		return 0, os.ErrClosed
	default:
	}
	n, err := reader.reader.Read(buffer)
	if errors.Is(err, windows.ERROR_OPERATION_ABORTED) {
		select {
		case <-reader.done:
			return n, os.ErrClosed
		default:
		}
	}
	return n, err //nolint:wrapcheck // preserve file stream semantics
}

func (reader *windowsPipeReader) stop() error {
	// File.Close cancels pending pipe I/O once, then waits. That cancellation
	// can miss a Read that has entered Go's file code but has yet to submit
	// ReadFile. With done closed, retry until the last admitted read returns.
	for !reader.mu.TryLock() {
		var cancelErr error
		if err := reader.raw.Control(func(fd uintptr) {
			cancelErr = windows.CancelIoEx(windows.Handle(fd), nil)
		}); err != nil {
			return fmt.Errorf("access pipe handle: %w", err)
		}
		if cancelErr != nil && !errors.Is(cancelErr, windows.ERROR_NOT_FOUND) {
			return fmt.Errorf("cancel pipe read: %w", cancelErr)
		}
		time.Sleep(10 * time.Millisecond)
	}
	reader.mu.Unlock()
	return nil
}
