package netconn

import (
	"net"

	"golang.org/x/sys/unix"
)

const (
	udpReceiveDst4 = unix.IP_RECVDSTADDR
	udpSendmsgTrap = unix.SYS_SENDMSG
)

func udp4ReplyControl(message, data []byte) []byte {
	if len(data) != net.IPv4len {
		return nil
	}
	return udp4MappedReplyControl(message, net.IP(data))
}

func udp4MappedReplyControl(message []byte, ip net.IP) []byte {
	if !assignedUDPSource4(ip) {
		return nil
	}
	// IP_RECVDSTADDR and IP_SENDSRCADDR are aliases. A dual-stack socket
	// can also send the mapped address in its original IPV6_PKTINFO.
	return message
}
