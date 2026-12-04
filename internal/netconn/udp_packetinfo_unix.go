//go:build darwin || freebsd || linux

package netconn

import (
	"errors"
	"fmt"
	"net"

	"golang.org/x/sys/unix"
)

// A dual-stack socket can report both IPv4 and IPv6 packet information.
var udpPacketInfoSize = unix.CmsgSpace(12) + unix.CmsgSpace(unix.SizeofInet6Pktinfo)

func enableUDPReplySource(fd uintptr, network string) error {
	err4 := unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, udpReceiveDst4, 1)
	// IPv6-only sockets can reject the IPv4 option.
	if err4 != nil {
		unavailable := errors.Is(err4, unix.ENOPROTOOPT) || errors.Is(err4, unix.EAFNOSUPPORT) || errors.Is(err4, unix.EINVAL)
		if network == "udp4" || !unavailable {
			return fmt.Errorf("enable IPv4 UDP destination information: %w", err4)
		}
	}
	if network == "udp4" {
		return nil
	}
	if err := unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_RECVPKTINFO, 1); err != nil {
		return fmt.Errorf("enable IPv6 UDP destination information: %w", err)
	}
	return nil
}

func udpReplyControl(control []byte, flags int) []byte {
	if flags&unix.MSG_CTRUNC != 0 {
		return nil
	}
	var mapped []byte
	for len(control) > 0 {
		header, data, rest, err := unix.ParseOneSocketControlMessage(control)
		if err != nil {
			return nil
		}
		message := control[:len(control)-len(rest)]
		control = rest
		switch {
		case header.Level == unix.IPPROTO_IP && header.Type == udpReceiveDst4:
			return udp4ReplyControl(message, data)
		case header.Level == unix.IPPROTO_IPV6 && header.Type == unix.IPV6_PKTINFO && len(data) == unix.SizeofInet6Pktinfo:
			ip := net.IP(data[:net.IPv6len])
			if ip.IsUnspecified() || ip.IsMulticast() {
				return nil
			}
			// Link-local addresses need their interface scope. Other replies
			// allow normal routing back to the sender.
			if !ip.IsLinkLocalUnicast() {
				clear(data[net.IPv6len:])
			}
			if ip.To4() == nil {
				return message
			}
			mapped = udp4MappedReplyControl(message, ip)
		}
	}
	return mapped
}

// The IPv4 header destination may be a directed broadcast. Where the kernel
// supplies only the header address, select it only if assigned to this host.
func assignedUDPSource4(ip net.IP) bool {
	addresses, err := net.InterfaceAddrs()
	if err != nil {
		return false
	}
	for _, address := range addresses {
		if local, ok := address.(*net.IPNet); ok && local.IP.Equal(ip) {
			return true
		}
	}
	return false
}
