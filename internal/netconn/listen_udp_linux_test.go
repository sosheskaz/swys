package netconn

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestWildcardUDPRepliesToLoopbackBroadcastFromUnicast(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	listener, err := ListenUDP(ctx, ":0")
	require.NoError(t, err)
	t.Cleanup(func() { closeTestUDPConnection(t, listener) })
	local, err := netip.ParseAddrPort(listener.LocalAddr().String())
	require.NoError(t, err)
	client, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	t.Cleanup(func() { closeTestUDPConnection(t, client) })
	require.NoError(t, client.SetDeadline(time.Now().Add(3*time.Second)))

	// Linux routes the directed broadcast of 127/8 entirely over loopback.
	broadcast := netip.AddrPortFrom(netip.MustParseAddr("127.255.255.255"), local.Port())
	_, err = client.WriteToUDPAddrPort([]byte("local request"), broadcast)
	require.NoError(t, err)
	request, peer, err := ReceiveUDPFrom(ctx, listener)
	require.NoError(t, err)
	require.NoError(t, SendUDPTo(ctx, listener, request, peer))
	var response [32]byte
	n, source, err := client.ReadFromUDPAddrPort(response[:])
	require.NoError(t, err)
	assert.Equal(t, "local request", string(response[:n]))
	assert.Equal(t, netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), local.Port()), source)
}
