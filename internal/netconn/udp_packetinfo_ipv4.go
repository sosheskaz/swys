//go:build darwin || linux

package netconn

import (
	"net"
	"runtime"

	"golang.org/x/net/ipv4"
	"golang.org/x/sys/unix"
)

const udpReceiveDst4 = unix.IP_PKTINFO

func udp4ReplyControl(_, data []byte) []byte {
	if len(data) != unix.SizeofInet4Pktinfo {
		return nil
	}
	// in_pktinfo contains an interface index, a local address and the
	// header destination, in that order. Linux supplies the local unicast
	// address even for a broadcast or multicast request.
	if runtime.GOOS == "linux" {
		return (&ipv4.ControlMessage{Src: net.IP(data[4:8])}).Marshal()
	}
	return udp4MappedReplyControl(nil, net.IP(data[8:12]))
}

func udp4MappedReplyControl(_ []byte, ip net.IP) []byte {
	if !assignedUDPSource4(ip) {
		return nil
	}
	return (&ipv4.ControlMessage{Src: ip}).Marshal()
}
