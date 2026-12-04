//go:build unix

package http

import "golang.org/x/sys/unix"

const httpUploadOpenFlags = unix.O_NONBLOCK | unix.O_NOCTTY
