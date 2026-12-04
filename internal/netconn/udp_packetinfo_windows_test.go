package netconn

import (
	"encoding/binary"
	"net"
	"net/netip"
	"testing"
	"unsafe"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/windows"
)

func TestWindowsUDPReplyPacketInfo(t *testing.T) {
	t.Parallel()
	for _, address := range []string{"192.0.2.17", "::ffff:192.0.2.17", "2001:db8::17", "fe80::17"} {
		t.Run(address, func(t *testing.T) {
			t.Parallel()
			ip := netip.MustParseAddr(address)
			received := testWindowsPacketInfo(ip, 37)
			want := testWindowsPacketInfo(ip.Unmap(), 37)
			require.Equal(t, want, udpReplyControl(received, 0))
		})
	}
	t.Run("mapped group destinations", func(t *testing.T) {
		t.Parallel()
		multicast := testWindowsPacketInfo(netip.MustParseAddr("::ffff:239.0.0.1"), 37)
		broadcast := testWindowsPacketInfo(netip.MustParseAddr("::ffff:192.0.2.255"), 37)
		require.Empty(t, udpReplyControl(multicast, 0))
		require.Empty(t, udpReplyControl(broadcast, windows.MSG_BCAST))
	})
}

func TestWindowsUDPReplyErrorIncludesSelectedSource(t *testing.T) {
	t.Parallel()
	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	require.NoError(t, socket.Close())
	peer := UDPReplyAddr{
		Remote:  net.UDPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.1:12345")),
		control: testWindowsPacketInfo(netip.MustParseAddr("127.0.0.2"), 9),
	}
	_, err = writeUDPReply(socket, []byte("reply"), peer)
	require.ErrorIs(t, err, net.ErrClosed)
	require.ErrorContains(t, err, "5-byte UDP reply from 127.0.0.2 on interface 9 to 127.0.0.1:12345")
}

func testWindowsPacketInfo(ip netip.Addr, ifIndex uint32) []byte {
	address := ip.AsSlice()
	length := wsaHeaderSize + len(address) + 4
	control := make([]byte, (length+wsaAlignment-1)&^(wsaAlignment-1))
	header := (*windows.WSACMSGHDR)(unsafe.Pointer(&control[0]))
	header.Len = uintptr(length)
	header.Level, header.Type = windows.IPPROTO_IP, windows.IP_PKTINFO
	if ip.Is6() {
		header.Level, header.Type = windows.IPPROTO_IPV6, windows.IPV6_PKTINFO
	}
	copy(control[wsaHeaderSize:], address)
	binary.NativeEndian.PutUint32(control[wsaHeaderSize+len(address):], ifIndex)
	return control
}
