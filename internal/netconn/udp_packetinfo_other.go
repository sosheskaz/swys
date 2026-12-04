//go:build !darwin && !freebsd && !linux && !windows

package netconn

const udpPacketInfoSize = 0

func enableUDPReplySource(uintptr, string) error { return nil }

func udpReplyControl([]byte, int) []byte { return nil }
