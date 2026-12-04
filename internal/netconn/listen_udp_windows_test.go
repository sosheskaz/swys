package netconn

import (
	"encoding/binary"
	"net"
	"net/netip"
	"testing"
	"time"
	"unsafe"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/windows"
)

func TestWindowsUDPAlternateLoopbackReply(t *testing.T) {
	t.Parallel()
	// The explicitly bound socket checks whether Winsock can use the test
	// address without packet info. The wildcard sockets exercise each family.
	for _, test := range []struct{ name, network, bind string }{
		{"explicit IPv4", "udp4", "127.0.0.2:0"},
		{"wildcard IPv4", "udp4", "0.0.0.0:0"},
		{"wildcard dual stack", "udp", ":0"},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			config := net.ListenConfig{Control: configureUDPReplySource}
			socket, err := config.ListenPacket(t.Context(), test.network, test.bind)
			require.NoError(t, err, "bind listener")
			t.Cleanup(func() { closeTestUDPConnection(t, socket) })
			listener, ok := socket.(*net.UDPConn)
			require.True(t, ok, "listener type %T", socket)
			local, err := netip.ParseAddrPort(listener.LocalAddr().String())
			require.NoError(t, err)
			target := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.2"), local.Port())
			client, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			require.NoError(t, err, "bind unconnected client")
			t.Cleanup(func() { closeTestUDPConnection(t, client) })
			deadline := time.Now().Add(3 * time.Second)
			require.NoError(t, listener.SetDeadline(deadline))
			require.NoError(t, client.SetDeadline(deadline))

			_, err = client.WriteToUDPAddrPort([]byte("request"), target)
			require.NoError(t, err, "send request to %s", target)
			var payload [32]byte
			var control [udpPacketInfoSize]byte
			n, used, flags, peer, err := listener.ReadMsgUDP(payload[:], control[:])
			require.NoError(t, err, "receive request addressed to %s", target)
			require.Equal(t, "request", string(payload[:n]))
			t.Logf("listener %s received %d bytes from %s with flags %#x", listener.LocalAddr(), n, peer, flags)
			logWindowsUDPControl(t, "received", control[:used])

			reply := udpReplyControl(control[:used], flags)
			logWindowsUDPControl(t, "selected", reply)
			if len(reply) == 0 {
				n, err = listener.WriteToUDP([]byte("reply"), peer)
			} else {
				n, _, err = listener.WriteMsgUDP([]byte("reply"), reply, peer)
			}
			t.Logf("native reply to %s returned %d bytes and error %v", peer, n, err)
			require.NoError(t, err, "send reply")
			// An unconnected client can report a misaddressed reply that the
			// connected CLI fixture's socket would otherwise silently discard.
			n, source, err := client.ReadFromUDPAddrPort(payload[:])
			require.NoError(t, err, "receive reply from listener")
			assert.Equal(t, "reply", string(payload[:n]))
			assert.Equal(t, target, source, "actual reply source")
		})
	}
}

func logWindowsUDPControl(t *testing.T, label string, control []byte) {
	t.Helper()
	t.Logf("%s control (%d bytes): %x", label, len(control), control)
	for len(control) >= wsaHeaderSize {
		header := (*windows.WSACMSGHDR)(unsafe.Pointer(&control[0]))
		if header.Len < uintptr(wsaHeaderSize) || header.Len > uintptr(len(control)) {
			return
		}
		data := control[wsaHeaderSize:header.Len]
		isIPv4 := header.Level == windows.IPPROTO_IP && header.Type == windows.IP_PKTINFO && len(data) == int(unsafe.Sizeof(windows.IN_PKTINFO{}))
		isIPv6 := header.Level == windows.IPPROTO_IPV6 && header.Type == windows.IPV6_PKTINFO && len(data) == int(unsafe.Sizeof(windows.IN6_PKTINFO{}))
		if isIPv4 || isIPv6 {
			address, _ := netip.AddrFromSlice(data[:len(data)-4])
			index := binary.NativeEndian.Uint32(data[len(data)-4:])
			t.Logf("%s packet info level=%d type=%d address=%s interface=%d", label, header.Level, header.Type, address, index)
		}
		size := min((int(header.Len)+wsaAlignment-1)&^(wsaAlignment-1), len(control))
		control = control[size:]
	}
}
