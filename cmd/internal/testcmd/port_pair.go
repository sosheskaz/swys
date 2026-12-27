package testcmd

import (
	"context"
	"errors"
	"fmt"
	"net"
	"testing"
)

// ListenLocalTCPAndUDP binds TCP and UDP to one IPv4 loopback port.
// The caller owns both sockets and must close them.
func ListenLocalTCPAndUDP(tb testing.TB) (net.Listener, net.PacketConn) {
	tb.Helper()
	listenConfig := net.ListenConfig{}
	tcpListener, udpConn, err := listenLocalTCPAndUDPWith(tb.Context(), listenConfig.ListenPacket)
	if err != nil {
		tb.Fatalf("bind TCP and UDP on one loopback port: %v", err)
	}
	return tcpListener, udpConn
}

// localPortPairAttempts bounds listenLocalTCPAndUDPWith. Each protocol picks
// half the candidates, more than the 200-port excluded blocks seen on Windows
// runners.
const localPortPairAttempts = 512

// listenLocalTCPAndUDPWith binds TCP and, through listenPacket, UDP to one
// loopback port. Windows excludes port blocks per protocol and assigns port-0
// binds sequentially, so once one protocol's picks enter a block excluded for
// the other, every twin is refused until the picks leave it. Attempts
// alternate which protocol picks the port.
func listenLocalTCPAndUDPWith(
	ctx context.Context,
	listenPacket func(context.Context, string, string) (net.PacketConn, error),
) (net.Listener, net.PacketConn, error) {
	listenConfig := net.ListenConfig{}
	var lastErrs [2]error
	for attempt := range localPortPairAttempts {
		if err := ctx.Err(); err != nil {
			return nil, nil, fmt.Errorf("bind loopback sockets: %w", err)
		}
		udpPicks := attempt%2 == 1
		tcpListener, udpConn, err := listenLocalPortPair(ctx, &listenConfig, listenPacket, udpPicks)
		if err == nil {
			return tcpListener, udpConn, nil
		}
		lastErrs[attempt%2] = err
	}
	return nil, nil, fmt.Errorf("%d attempts: %w", localPortPairAttempts, errors.Join(lastErrs[:]...))
}

// listenLocalPortPair binds the picking protocol to loopback port 0 and the
// other protocol to the port it got.
func listenLocalPortPair(
	ctx context.Context,
	listenConfig *net.ListenConfig,
	listenPacket func(context.Context, string, string) (net.PacketConn, error),
	udpPicks bool,
) (net.Listener, net.PacketConn, error) {
	if udpPicks {
		udpConn, err := listenPacket(ctx, "udp4", "127.0.0.1:0")
		if err != nil {
			return nil, nil, fmt.Errorf("UDP picks: %w", err)
		}
		tcpListener, err := listenConfig.Listen(ctx, "tcp4", udpConn.LocalAddr().String())
		if err != nil {
			return nil, nil, errors.Join(fmt.Errorf("UDP picks: %w", err), udpConn.Close())
		}
		return tcpListener, udpConn, nil
	}
	tcpListener, err := listenConfig.Listen(ctx, "tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, nil, fmt.Errorf("TCP picks: %w", err)
	}
	udpConn, err := listenPacket(ctx, "udp4", tcpListener.Addr().String())
	if err != nil {
		return nil, nil, errors.Join(fmt.Errorf("TCP picks: %w", err), tcpListener.Close())
	}
	return tcpListener, udpConn, nil
}
