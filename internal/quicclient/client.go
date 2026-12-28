// Package quicclient provides QUIC sockets, address resolution and dedicated sessions.
package quicclient

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"
	"os"
	"slices"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/sosheskaz/swys/internal/netconn"
)

// Open creates a UDP socket owned by the caller and shared across dial attempts.
func Open(ctx context.Context) (*quic.Transport, error) {
	return Bind(ctx, ":0")
}

// Bind creates a transport on a caller-owned socket at address.
func Bind(ctx context.Context, address string) (*quic.Transport, error) {
	// Avoid quic-go writing socket tuning warnings to the process's stderr.
	const warningSetting = "QUIC_GO_DISABLE_RECEIVE_BUFFER_WARNING"
	if _, set := os.LookupEnv(warningSetting); !set {
		if err := os.Setenv(warningSetting, "true"); err != nil {
			return nil, fmt.Errorf("configure QUIC buffer warnings: %w", err)
		}
	}
	socket, err := (&net.ListenConfig{}).ListenPacket(ctx, "udp", address)
	if err != nil {
		return nil, fmt.Errorf("open QUIC socket: %w", err)
	}
	return &quic.Transport{Conn: socket}, nil
}

// Resolve preserves ordered overrides and any addresses already resolved
// for the matching TCP race. The boolean marks an ordered override.
func Resolve(ctx context.Context, address string, resolver netconn.Resolver, targets []netip.AddrPort) ([]netip.AddrPort, bool, error) {
	if ips, port, ok := resolver.Lookup(address); ok {
		return netconn.Targets(ips, port), true, nil
	}
	if len(targets) > 0 {
		return targets, false, nil
	}
	host, service, err := net.SplitHostPort(address)
	if err != nil {
		return nil, false, fmt.Errorf("split QUIC address: %w", err)
	}
	port, err := net.DefaultResolver.LookupPort(ctx, "udp", service)
	if err != nil {
		return nil, false, fmt.Errorf("resolve QUIC port: %w", err)
	}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, false, fmt.Errorf("resolve QUIC host: %w", err)
	}
	return netconn.Targets(ips, uint16(port)), false, nil //nolint:gosec // LookupPort checks the 0-65535 range.
}

// Options configures a dedicated outbound QUIC session.
type Options struct {
	Resolver          netconn.Resolver
	InitialPacketSize int
}

// HandshakeConfig leaves setup timing to the context passed to Dial.
// A second timer can win even after the deadline if cancellation is delayed.
func HandshakeConfig(base *quic.Config, size int) (*quic.Config, error) {
	if size == 0 {
		size = MinInitialPacketSize
	}
	if err := ValidateInitialPacketSize(size); err != nil {
		return nil, err
	}
	// The HTTP/3 transport can share its config across concurrent dials.
	opts := base.Clone()
	// Zero selects quic-go's five-second default. Leave room for doubling
	// the idle interval and adding it to the monotonic clock without overflow.
	opts.HandshakeIdleTimeout = math.MaxInt64 / 4
	opts.InitialPacketSize = uint16(size)
	return opts, nil
}

// Dial opens one TLS-authenticated QUIC session. The caller supplies SNI and
// ALPN, and must call the returned function to close both session and socket.
func Dial(ctx context.Context, address string, config *tls.Config, options Options) (*quic.Conn, func() error, error) {
	return dial(ctx, address, config, options, 0)
}

// DialInteractive maintains connections across pauses in terminal or pipe input.
func DialInteractive(ctx context.Context, address string, config *tls.Config, options Options) (*quic.Conn, func() error, error) {
	return dial(ctx, address, config, options, 10*time.Second)
}

func dial(ctx context.Context, address string, config *tls.Config, options Options, keepAlive time.Duration) (*quic.Conn, func() error, error) {
	targets, override, err := Resolve(ctx, address, options.Resolver, nil)
	if err != nil {
		return nil, nil, err
	}
	transport, err := Open(ctx)
	if err != nil {
		return nil, nil, err
	}

	dial := func(ctx context.Context, target netip.AddrPort) (*quic.Conn, error) {
		opts := &quic.Config{KeepAlivePeriod: keepAlive, MaxIncomingStreams: -1, MaxIncomingUniStreams: -1}
		if slices.Contains(config.NextProtos, "h3") {
			// HTTP/3 peers need a control stream and both QPACK streams even
			// when we close after inspecting the certificate (RFC 9114 §6.2).
			opts.MaxIncomingUniStreams = 3
		}
		handshake, err := HandshakeConfig(opts, options.InitialPacketSize)
		if err != nil {
			return nil, err
		}
		attempt := &Attempt{Start: time.Now(), Target: target}
		session, err := transport.Dial(ctx, net.UDPAddrFromAddrPort(target), config, attempt.Observe(handshake))
		if err != nil {
			return nil, HandshakeError(attempt.Diagnose(err), handshake.InitialPacketSize)
		}
		return session, nil
	}
	closeConn := func(conn *quic.Conn) error {
		return conn.CloseWithError(0, "")
	}
	var conn *quic.Conn
	if override {
		conn, err = netconn.DialSeries(ctx, targets, dial)
	} else {
		conn, err = netconn.DialFamilies(ctx, targets, dial, closeConn)
	}
	if err != nil {
		return nil, nil, errors.Join(fmt.Errorf("connect QUIC to %s: %w", address, err), transport.Close(), transport.Conn.Close())
	}
	return conn, func() error { return errors.Join(closeConn(conn), transport.Close(), transport.Conn.Close()) }, nil
}
