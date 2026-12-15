package netconn

import "golang.org/x/sys/unix"

// unix.SendmsgN documents the raw call for a genuinely empty payload with
// control data. Its libSystem wrapper inserts a byte on macOS.
const udpSendmsgTrap = unix.SYS_SENDMSG //nolint:staticcheck // no exported empty-datagram libSystem wrapper
