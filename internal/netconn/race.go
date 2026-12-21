package netconn

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"
)

// Targets pairs the supplied IP addresses with a port, unmapping IPv4.
func Targets(ips []netip.Addr, port uint16) []netip.AddrPort {
	targets := make([]netip.AddrPort, len(ips))
	for i, ip := range ips {
		targets[i] = netip.AddrPortFrom(ip.Unmap(), port)
	}
	return targets
}

// DialFamilies follows the system resolver's preferred family and preserves order within
// each family. A stalled handshake must not block the other family indefinitely.
func DialFamilies[T any](ctx context.Context, targets []netip.AddrPort,
	dial func(context.Context, netip.AddrPort) (*T, error), discard func(*T) error,
) (*T, error) {
	var primary, fallback []netip.AddrPort
	for _, addr := range targets {
		if addr.Addr().Is4() == targets[0].Addr().Is4() {
			primary = append(primary, addr)
		} else {
			fallback = append(fallback, addr)
		}
	}
	if len(fallback) == 0 {
		return DialSeries(ctx, primary, dial)
	}
	return RaceDials(ctx, 250*time.Millisecond, func(ctx context.Context) (*T, error) {
		return DialSeries(ctx, primary, dial)
	}, func(ctx context.Context) (*T, error) {
		return DialSeries(ctx, fallback, dial)
	}, discard)
}

// DialSeries tries addresses in order within the remaining time budget.
func DialSeries[T any](ctx context.Context, targets []netip.AddrPort,
	dial func(context.Context, netip.AddrPort) (*T, error),
) (*T, error) {
	var failures error
	for index, target := range targets {
		if err := ctx.Err(); err != nil {
			return nil, errors.Join(failures, err)
		}
		attempt, cancel := ResolveAttemptContext(ctx, len(targets)-index)
		conn, err := dial(attempt, target)
		cancel()
		if err == nil {
			return conn, nil
		}
		failures = errors.Join(failures, fmt.Errorf("dial %s: %w", target, err))
	}
	if failures == nil {
		return nil, &net.DNSError{Err: "no addresses", IsNotFound: true}
	}
	return nil, failures
}

// RaceDials starts at most two candidates. Cancel on first success and
// account for every started dial before releasing the caller's resources.
func RaceDials[T any](ctx context.Context, delay time.Duration,
	first, second func(context.Context) (*T, error), discard func(*T) error,
) (*T, error) {
	race, cancel := context.WithCancel(ctx)
	defer cancel()
	type result struct {
		conn *T
		err  error
	}
	results := make(chan result, 2)
	start := func(dial func(context.Context) (*T, error)) {
		go func() {
			conn, err := dial(race)
			results <- result{conn, err}
		}()
	}
	start(first)
	pending := 1
	var timer <-chan time.Time
	if delay > 0 {
		if deadline, ok := ctx.Deadline(); ok {
			delay = min(delay, time.Until(deadline)/2)
		}
		timer = time.After(delay)
	} else {
		start(second)
		pending++
	}

	var winner *T
	var failures error
	for pending > 0 {
		select {
		case <-timer:
			timer = nil
			start(second)
			pending++
		case r := <-results:
			pending--
			switch {
			case r.err != nil:
				failures = errors.Join(failures, r.err)
				if timer != nil && race.Err() == nil {
					timer = nil
					start(second)
					pending++
				}
			case winner == nil:
				winner = r.conn
				cancel()
			default:
				// Both handshakes can succeed before cancellation propagates.
				_ = discard(r.conn) //nolint:errcheck // Unused connection cleanup cannot invalidate the winner.
			}
		}
	}
	if err := context.Cause(ctx); err != nil {
		if winner != nil {
			return nil, errors.Join(err, discard(winner))
		}
		return nil, errors.Join(err, failures)
	}
	if winner == nil {
		return nil, failures
	}
	return winner, nil
}
