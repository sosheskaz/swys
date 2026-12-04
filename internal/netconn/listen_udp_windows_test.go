package netconn

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"runtime/pprof"
	"strings"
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
	for _, test := range []struct {
		name, network, bind string
		connected, pending  bool
	}{
		{name: "explicit IPv4", network: "udp4", bind: "127.0.0.2:0"},
		{name: "wildcard IPv4", network: "udp4", bind: "0.0.0.0:0"},
		{name: "dual stack unconnected queued", network: "udp", bind: ":0"},
		{name: "dual stack unconnected pending", network: "udp", bind: ":0", pending: true},
		{name: "dual stack connected queued", network: "udp", bind: ":0", connected: true},
		{name: "dual stack connected pending", network: "udp", bind: ":0", connected: true, pending: true},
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
			source := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}
			var client *net.UDPConn
			if test.connected {
				client, err = net.DialUDP("udp4", source, net.UDPAddrFromAddrPort(target))
			} else {
				client, err = net.ListenUDP("udp4", source)
			}
			require.NoError(t, err, "open client")
			t.Cleanup(func() { closeTestUDPConnection(t, client) })
			exchange := windowsUDPExchange{listener: listener, client: client, target: target, pending: test.pending}
			peer, reply := exchange.request(t, "request")
			err = exchange.respond(t, peer, reply, "reply")
			if err == nil {
				return
			}
			t.Errorf("send selected reply: %v", err)
			if test.connected && errors.Is(err, windows.WSAEADDRNOTAVAIL) {
				exchange.compareSourceOnly(t, reply)
			}
		})
	}
}

type windowsUDPExchange struct {
	listener, client *net.UDPConn
	target           netip.AddrPort
	pending          bool
}

func (e windowsUDPExchange) request(t *testing.T, request string) (*net.UDPAddr, []byte) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	require.NoError(t, e.listener.SetDeadline(deadline))
	require.NoError(t, e.client.SetDeadline(deadline))
	send := func() error {
		var err error
		if e.client.RemoteAddr() != nil {
			_, err = e.client.Write([]byte(request))
		} else {
			_, err = e.client.WriteToUDPAddrPort([]byte(request), e.target)
		}
		if err != nil {
			return fmt.Errorf("send request to %s: %w", e.target, err)
		}
		return nil
	}
	var payload [32]byte
	control := make([]byte, udpPacketInfoSize)
	var n, used, flags int
	var peer *net.UDPAddr
	var readErr error
	receive := func(context.Context) {
		n, used, flags, peer, readErr = e.listener.ReadMsgUDP(payload[:], control)
	}
	if e.pending {
		sent := make(chan error, 1)
		label := t.Name() + "/" + request
		go func() {
			err := waitForWindowsUDPRead(label, deadline)
			if err == nil {
				err = send()
			}
			sent <- err
		}()
		pprof.Do(t.Context(), pprof.Labels("udp-read", label), receive)
		require.NoError(t, <-sent, "send after Winsock receive became pending")
	} else {
		require.NoError(t, send(), "send request to %s", e.target)
		waitForQueuedWindowsUDP(t, e.listener, len(request), deadline)
		receive(t.Context())
	}
	require.NoError(t, readErr, "receive request addressed to %s", e.target)
	require.Equal(t, request, string(payload[:n]))
	require.NotNil(t, peer, "received UDP address")
	t.Logf("listener %s received %q from %s (IP bytes %x, zone %q) with flags %#x",
		e.listener.LocalAddr(), request, peer, []byte(peer.IP), peer.Zone, flags)
	logWindowsUDPControl(t, "received", control[:used])
	reply := udpReplyControl(control[:used], flags)
	logWindowsUDPControl(t, "selected", reply)
	return peer, reply
}

func waitForQueuedWindowsUDP(t *testing.T, listener *net.UDPConn, size int, deadline time.Time) {
	t.Helper()
	raw, err := listener.SyscallConn()
	require.NoError(t, err)
	// Winsock FIONREAD (_IOR('f', 127, u_long)) reports queued bytes
	// without removing the datagram. Each exchange sends one nonempty request.
	const fionread = windows.IOC_OUT | 4<<16 | 'f'<<8 | 127
	for time.Now().Before(deadline) {
		var queued, returned uint32
		var queryErr error
		err = raw.Control(func(fd uintptr) {
			queryErr = windows.WSAIoctl(windows.Handle(fd), fionread, nil, 0,
				(*byte)(unsafe.Pointer(&queued)), uint32(unsafe.Sizeof(queued)), &returned, nil, 0)
		})
		require.NoError(t, errors.Join(err, queryErr), "query listener receive queue")
		if queued > 0 {
			require.EqualValues(t, size, queued, "queued request bytes")
			t.Logf("FIONREAD observed %d queued request bytes before ReadMsgUDP", queued)
			return
		}
		time.Sleep(min(5*time.Millisecond, time.Until(deadline)))
	}
	t.Fatal("listener receive queue stayed empty until the request deadline")
}

// A goroutine entering ReadMsgUDP is insufficient: the datagram can arrive
// before WSARecvMsg is submitted. Observe its netpoll wait before sending.
func waitForWindowsUDPRead(label string, deadline time.Time) error {
	profile := pprof.Lookup("goroutine")
	for time.Now().Before(deadline) {
		var stacks bytes.Buffer
		if err := profile.WriteTo(&stacks, 1); err != nil {
			return fmt.Errorf("read goroutine profile: %w", err)
		}
		for sample := range strings.SplitSeq(stacks.String(), "\n\n") {
			waiting := strings.Contains(sample, "internal/poll.runtime_pollWait") && strings.Contains(sample, "net.(*UDPConn).ReadMsgUDP")
			if waiting && strings.Contains(sample, label) {
				return nil
			}
		}
		time.Sleep(min(5*time.Millisecond, time.Until(deadline)))
	}
	return fmt.Errorf("waiting for the labeled UDP receive to enter netpoll: %w", context.DeadlineExceeded)
}

func (e windowsUDPExchange) respond(t *testing.T, peer *net.UDPAddr, control []byte, response string) error {
	t.Helper()
	var n int
	var err error
	if len(control) == 0 {
		n, err = e.listener.WriteToUDP([]byte(response), peer)
	} else {
		n, _, err = e.listener.WriteMsgUDP([]byte(response), control, peer)
	}
	t.Logf("native send of %q to %s returned %d bytes and error %v", response, peer, n, err)
	if err != nil {
		return fmt.Errorf("send UDP reply: %w", err)
	}
	var payload [32]byte
	if e.client.RemoteAddr() != nil {
		// A connected UDP socket accepts only its remote IP and port.
		n, err = e.client.Read(payload[:])
		require.NoError(t, err, "receive from connected peer %s", e.target)
	} else {
		var source netip.AddrPort
		n, source, err = e.client.ReadFromUDPAddrPort(payload[:])
		require.NoError(t, err, "receive reply from listener")
		t.Logf("unconnected client received reply from %s", source)
		assert.Equal(t, e.target, source, "actual reply source")
	}
	assert.Equal(t, response, string(payload[:n]))
	return nil
}

func (e windowsUDPExchange) compareSourceOnly(t *testing.T, original []byte) {
	t.Helper()
	sourceOnly := testWindowsPacketInfo(e.target.Addr(), 0)
	addressEnd := wsaHeaderSize + net.IPv4len
	if len(original) != len(sourceOnly) || !bytes.Equal(original[:addressEnd], sourceOnly[:addressEnd]) || bytes.Equal(original, sourceOnly) {
		t.Log("selected control does not contain the expected IPv4 address with a nonzero interface")
		return
	}
	// A second request and a distinct response preclude mistaking any late
	// datagram from the first exchange for this diagnostic result.
	peer, selected := e.request(t, "source-only request")
	require.Equal(t, original, selected, "fresh request selected different packet info")
	logWindowsUDPControl(t, "source only", sourceOnly)
	require.NoError(t, e.respond(t, peer, sourceOnly, "source-only reply"))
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
