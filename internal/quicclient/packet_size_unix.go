//go:build !windows

package quicclient

import "syscall"

const errMessageTooLong = syscall.EMSGSIZE
