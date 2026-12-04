package netconn

import (
	"encoding/binary"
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
		size := min((int(header.Len)+wsaAlignment-1)&^(wsaAlignment-1), len(control))
		message := control[:size]
		control = control[size:]
		if reply := windowsUDPReplyMessage(header, message); reply != nil {
			return reply
		}
	}
	return nil
}

func windowsUDPReplyMessage(header *windows.WSACMSGHDR, message []byte) []byte {
	data := message[wsaHeaderSize:header.Len]
	ip, ifIndex := windowsUDPPacketAddress(header, data)
	if ip == nil || ip.IsUnspecified() || ip.IsMulticast() || ip.Equal(net.IPv4bcast) {
		return nil
	}
	if ipv4 := ip.To4(); ipv4 != nil && header.Level == windows.IPPROTO_IPV6 {
		// A dual-stack socket can receive mapped IPv6 packet info, but
		// WSASendMsg needs IPv4 packet info to select an IPv4 source.
		outgoing := windows.IN_PKTINFO{Addr: [net.IPv4len]byte(ipv4), Ifindex: ifIndex}
		*(*windows.IN_PKTINFO)(unsafe.Pointer(&data[0])) = outgoing
		header.Level, header.Type = windows.IPPROTO_IP, windows.IP_PKTINFO
		header.Len = uintptr(wsaHeaderSize) + unsafe.Sizeof(outgoing)
		return message[:header.Len] // WSACMSGHDR plus IN_PKTINFO is already aligned
	}
	return message
}

func windowsUDPPacketAddress(header *windows.WSACMSGHDR, data []byte) (net.IP, uint32) {
	switch {
	case header.Level == windows.IPPROTO_IP && header.Type == windows.IP_PKTINFO && len(data) == int(unsafe.Sizeof(windows.IN_PKTINFO{})):
		return net.IP(data[:net.IPv4len]), binary.NativeEndian.Uint32(data[net.IPv4len:])
	case header.Level == windows.IPPROTO_IPV6 && header.Type == windows.IPV6_PKTINFO && len(data) == int(unsafe.Sizeof(windows.IN6_PKTINFO{})):
		return net.IP(data[:net.IPv6len]), binary.NativeEndian.Uint32(data[net.IPv6len:])
	default:
		return nil, 0
	}
}

func writeUDPReply(connection *net.UDPConn, payload []byte, peer UDPReplyAddr) (int, error) {
	n, _, err := connection.WriteMsgUDP(payload, peer.control, peer.Remote)
	if err != nil {
		return n, windowsUDPWriteError(err, len(payload), peer)
	}
	// Go 1.27.4 passes no byte-count pointer to WSASendMsg. Synchronous
	// success can report zero even though UDP accepted the entire datagram.
	if n == 0 {
		return len(payload), nil
	}
	return n, nil
}

func windowsUDPWriteError(err error, size int, peer UDPReplyAddr) error {
	control := peer.control
	if len(control) >= wsaHeaderSize {
		header := (*windows.WSACMSGHDR)(unsafe.Pointer(&control[0]))
		if header.Len >= uintptr(wsaHeaderSize) && header.Len <= uintptr(len(control)) {
			source, ifIndex := windowsUDPPacketAddress(header, control[wsaHeaderSize:header.Len])
			if source != nil {
				return fmt.Errorf("write %d-byte UDP reply from %s on interface %d to %s (packet info level %d, %d bytes): %w",
					size, source, ifIndex, peer.Remote.AddrPort(), header.Level, len(control), err)
			}
		}
	}
	return fmt.Errorf("write %d-byte UDP reply with unrecognized %d-byte packet info: %w", size, len(control), err)
}
