//go:build unix

package http

import (
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

const httpUploadOpenFlags = unix.O_NONBLOCK | unix.O_NOCTTY

// restoreHTTPUploadBlocking clears the O_NONBLOCK used to open a verified
// regular file. Go keeps a caller-selected O_NONBLOCK, and a filesystem that
// honors it for regular files could fail a read with EAGAIN instead of waiting.
func restoreHTTPUploadBlocking(file *os.File) error {
	raw, err := file.SyscallConn()
	if err != nil {
		return fmt.Errorf("access HTTP upload descriptor: %w", err)
	}
	var controlErr error
	if err := raw.Control(func(fd uintptr) {
		controlErr = unix.SetNonblock(int(fd), false)
	}); err != nil {
		return fmt.Errorf("access HTTP upload descriptor: %w", err)
	}
	if controlErr != nil {
		return fmt.Errorf("restore blocking HTTP upload reads: %w", controlErr)
	}
	return nil
}
