package testcmd

import (
	"context"
	"errors"
	"net"
	"os"
	"strings"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The refusals model a Windows runner where the UDP twin of every TCP-picked
// port failed to bind.
func TestListenLocalTCPAndUDPWhenEveryUDPTwinIsRefused(t *testing.T) {
	t.Parallel()
	listenConfig := net.ListenConfig{}
	refuseUDPTwins := func(ctx context.Context, network, address string) (net.PacketConn, error) {
		if !strings.HasSuffix(address, ":0") {
			const wsaAccessDenied syscall.Errno = 10013
			return nil, &net.OpError{Op: "listen", Net: network, Err: os.NewSyscallError("bind", wsaAccessDenied)}
		}
		return listenConfig.ListenPacket(ctx, network, address)
	}
	tcpListener, udpConn, err := listenLocalTCPAndUDPWith(t.Context(), refuseUDPTwins)
	require.NoError(t, err)
	assert.Equal(t, tcpListener.Addr().String(), udpConn.LocalAddr().String())
	require.NoError(t, errors.Join(udpConn.Close(), tcpListener.Close()), "close port pair")
}

func TestListenLocalTCPAndUDPStopsOnCancellation(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	calls := 0
	refuse := func(context.Context, string, string) (net.PacketConn, error) {
		calls++
		cancel()
		return nil, syscall.EADDRINUSE
	}
	_, _, err := listenLocalTCPAndUDPWith(ctx, refuse)
	require.ErrorIs(t, err, context.Canceled)
	assert.Equal(t, 1, calls)
}

func TestListenLocalTCPAndUDPExhaustsBothChoices(t *testing.T) {
	t.Parallel()
	var tcpPicks, udpPicks int
	refuse := func(_ context.Context, _, address string) (net.PacketConn, error) {
		if strings.HasSuffix(address, ":0") {
			udpPicks++
			return nil, syscall.EACCES
		}
		tcpPicks++
		return nil, syscall.EADDRINUSE
	}
	_, _, err := listenLocalTCPAndUDPWith(t.Context(), refuse)
	require.ErrorIs(t, err, syscall.EADDRINUSE)
	require.ErrorIs(t, err, syscall.EACCES)
	assert.Equal(t, localPortPairAttempts/2, tcpPicks)
	assert.Equal(t, localPortPairAttempts/2, udpPicks)
}
