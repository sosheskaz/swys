package netconn

import (
	"errors"
	"fmt"
	"net"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	wsaHeaderSize     = int(unsafe.Sizeof(windows.WSACMSGHDR{}))
	wsaAlignment      = int(unsafe.Sizeof(uintptr(0)))
	udpPacketInfoSize = 2 * (wsaHeaderSize + net.IPv6len + wsaAlignment)
)

func enableUDPReplySource(fd uintptr, network string) error {
	socket := windows.Handle(fd)
	err4 := windows.SetsockoptInt(socket, windows.IPPROTO_IP, windows.IP_PKTINFO, 1)
	// Dual-stack sockets require both options. IPv4 can be disabled on
	// the host while an IPv6 wildcard listener is still available.
	if err4 != nil {
		unavailable := errors.Is(err4, windows.WSAEINVAL) || errors.Is(err4, windows.WSAEAFNOSUPPORT)
		if network == "udp4" || !unavailable {
			return fmt.Errorf("enable IPv4 UDP destination information: %w", err4)
		}
	}
	if network == "udp4" {
		return nil
	}
	if err := windows.SetsockoptInt(socket, windows.IPPROTO_IPV6, windows.IPV6_PKTINFO, 1); err != nil {
		return fmt.Errorf("enable IPv6 UDP destination information: %w", err)
	}
	return nil
}

func udpReplyControl(control []byte, flags int) []byte {
	if flags&(windows.MSG_CTRUNC|windows.MSG_BCAST|windows.MSG_MCAST) != 0 {
		return nil
	}
	for len(control) >= wsaHeaderSize {
		header := (*windows.WSACMSGHDR)(unsafe.Pointer(&control[0]))
		if header.Len < uintptr(wsaHeaderSize) || header.Len > uintptr(len(control)) {
			return nil
		}
		data := control[wsaHeaderSize:header.Len]
		size := min((int(header.Len)+wsaAlignment-1)&^(wsaAlignment-1), len(control))
		message := control[:size]
		control = control[size:]
		if prepareWindowsReplyInfo(header, data) {
			return message
		}
	}
	return nil
}

func prepareWindowsReplyInfo(header *windows.WSACMSGHDR, data []byte) bool {
	var ip net.IP
	switch {
	case header.Level == windows.IPPROTO_IP && header.Type == windows.IP_PKTINFO && len(data) == int(unsafe.Sizeof(windows.IN_PKTINFO{})):
		ip = net.IP(data[:net.IPv4len])
	case header.Level == windows.IPPROTO_IPV6 && header.Type == windows.IPV6_PKTINFO && len(data) == int(unsafe.Sizeof(windows.IN6_PKTINFO{})):
		ip = net.IP(data[:net.IPv6len])
		if ip.To4() != nil {
			return false // WSASendMsg requires IPv4 packet info for a mapped peer
		}
	default:
		return false
	}
	if ip.IsUnspecified() || ip.IsMulticast() || ip.Equal(net.IPv4bcast) {
		return false
	}
	if header.Level == windows.IPPROTO_IP || !ip.IsLinkLocalUnicast() {
		clear(data[len(ip):]) // let the source address determine routing
	}
	return true
}
