//go:build unix

package commandio

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"golang.org/x/sys/unix"
)

func openStreamFIFO(ctx context.Context, path string) (*os.File, error) {
	for {
		if err := context.Cause(ctx); err != nil {
			return nil, fmt.Errorf("open output FIFO: %w", err)
		}
		fd, err := unix.Open(path, unix.O_WRONLY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
		if err == nil {
			// NewFile makes a nonblocking descriptor pollable, including FIFO
			// writers on Darwin where os.OpenFile disables kqueue for FIFOs.
			return os.NewFile(uintptr(fd), path), nil
		}
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if !errors.Is(err, unix.ENXIO) {
			return nil, fmt.Errorf("open output FIFO %q: %w", path, err)
		}
		// A nonblocking write-only open reports ENXIO until a reader arrives.
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("open output FIFO: %w", context.Cause(ctx))
		case <-time.After(10 * time.Millisecond):
		}
	}
}

func streamFIFOWriter(ctx context.Context, file *os.File) (io.WriteCloser, error) {
	if err := file.SetWriteDeadline(time.Time{}); err != nil {
		return nil, fmt.Errorf("prepare FIFO write deadline: %w", err)
	}
	return &streamFIFO{file: file, ctx: ctx, stop: context.AfterFunc(ctx, func() {
		_ = file.SetWriteDeadline(time.Now()) //nolint:errcheck // the owned descriptor supports deadlines until closed
	})}, nil
}

type streamFIFO struct {
	file *os.File
	ctx  context.Context //nolint:containedctx // io.Writer has no context argument.
	stop func() bool
}

func (fifo *streamFIFO) Write(data []byte) (int, error) {
	if err := context.Cause(fifo.ctx); err != nil {
		return 0, fmt.Errorf("write output FIFO: %w", err)
	}
	n, err := fifo.file.Write(data)
	if err != nil && fifo.ctx.Err() != nil {
		return n, fmt.Errorf("write output FIFO: %w", context.Cause(fifo.ctx))
	}
	return n, err //nolint:wrapcheck // the response writer adds operation context
}

// Close stops deadline forwarding and releases the owned FIFO.
func (fifo *streamFIFO) Close() error {
	fifo.stop()
	return fifo.file.Close() //nolint:wrapcheck // preserve the destination close error
}
