//go:build unix

package commandio

import (
	"context"
	"errors"
	"fmt"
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
