package httpclient

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/netip"
	"strconv"
	"sync"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/quic-go/quic-go/http3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sosheskaz/swys/internal/netconn"
)

func TestFullAutoHeadStart(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name           string
		deadline, want time.Duration
		failEarly      bool
	}{
		{name: "advertised", deadline: time.Second, want: 100 * time.Millisecond},
		{name: "short budget", deadline: 40 * time.Millisecond, want: 20 * time.Millisecond},
		{name: "immediate failure", deadline: time.Second, failEarly: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(t.Context(), test.deadline)
				defer cancel()
				start := time.Now()
				tcp := &negotiatedRoute{close: func() error { return nil }}
				winner, err := raceHandshakes(ctx, true, func(ctx context.Context) (*negotiatedRoute, error) {
					if test.failEarly {
						return nil, syscall.ECONNREFUSED
					}
					<-ctx.Done()
					return nil, ctx.Err()
				}, func(context.Context) (*negotiatedRoute, error) {
					assert.Equal(t, test.want, time.Since(start))
					return tcp, nil
				})
				require.NoError(t, err)
				assert.Same(t, tcp, winner)
				assert.Equal(t, test.want, time.Since(start))
			})
		})
	}
}

func TestFullAutoClosesLateConnections(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		var closed int
		closeConn := func() error { closed++; return nil }
		first := &negotiatedRoute{close: closeConn}
		early := func(context.Context) (*negotiatedRoute, error) { return first, nil }
		late := func(ctx context.Context) (*negotiatedRoute, error) {
			<-ctx.Done()
			return &negotiatedRoute{close: closeConn}, nil
		}
		winner, err := raceHandshakes(t.Context(), false, early, late)
		require.NoError(t, err)
		assert.Same(t, first, winner)
		assert.Equal(t, 1, closed)

		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		winner, err = raceHandshakes(ctx, false, late, late)
		require.ErrorIs(t, err, context.DeadlineExceeded)
		assert.Nil(t, winner)
		assert.Equal(t, 3, closed)
	})
}

func TestFullAutoObservesPreconnectedQUICHandshake(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(t.Context())
	peer, err := (&net.ListenConfig{}).ListenPacket(ctx, "udp", "127.0.0.1:0")
	defer cancel()
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, peer.Close()) })
	ctx, diagnose := WithSetupDiagnostics(ctx)
	endpoint := peer.LocalAddr().String()
	transport := fullAutoTransport{options: Options{Mode: FullAuto}}
	done := make(chan error, 1)
	go func() {
		route, err := transport.quicRoute(ctx, endpoint, &tls.Config{MinVersion: tls.VersionTLS13}, nil)
		if route != nil {
			err = route.close()
		}
		done <- err
	}()
	defer func() {
		cancel()
		assert.ErrorIs(t, <-done, context.Canceled)
	}()
	require.NoError(t, peer.SetReadDeadline(time.Now().Add(3*time.Second)))
	_, _, err = peer.ReadFrom(make([]byte, 1500))
	require.NoError(t, err)
	err = diagnose(context.DeadlineExceeded)
	require.ErrorIs(t, err, context.DeadlineExceeded)
	assert.Contains(t, err.Error(), "no QUIC response from "+endpoint)
}

type fullAutoResolver struct {
	ips []netip.Addr
}

func (r fullAutoResolver) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	// Give the parallel record query time to finish or block.
	time.Sleep(time.Millisecond)
	return r.ips, nil
}

func TestFullAutoAdvisoryDNS(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		ips := []netip.Addr{netip.MustParseAddr("192.0.2.1")}
		lookupIP := fullAutoResolver{ips: ips}.LookupNetIP
		lookupHint := func(context.Context, string, uint16) (bool, error) { return true, nil }
		targets, hint, err := resolveFullAuto(t.Context(), "origin.test", 443, nil, lookupHint, lookupIP)
		require.NoError(t, err)
		assert.Equal(t, hintHTTP3, hint)
		assert.Equal(t, []netip.AddrPort{netip.MustParseAddrPort("192.0.2.1:443")}, targets)

		lookupHint = func(context.Context, string, uint16) (bool, error) { return false, nil }
		_, hint, err = resolveFullAuto(t.Context(), "origin.test", 443, nil, lookupHint, lookupIP)
		require.NoError(t, err)
		assert.Equal(t, hintNone, hint)

		lookupHint = func(context.Context, string, uint16) (bool, error) { return false, syscall.ECONNREFUSED }
		_, hint, err = resolveFullAuto(t.Context(), "origin.test", 443, nil, lookupHint, lookupIP)
		require.NoError(t, err)
		assert.Equal(t, hintFailed, hint)

		var canceled bool
		lookupHint = func(ctx context.Context, _ string, _ uint16) (bool, error) {
			<-ctx.Done()
			canceled = true
			return false, ctx.Err()
		}
		start := time.Now()
		_, hint, err = resolveFullAuto(t.Context(), "origin.test", 443, nil, lookupHint, lookupIP)
		require.NoError(t, err)
		assert.Equal(t, hintLate, hint)
		assert.Equal(t, time.Millisecond, time.Since(start))
		synctest.Wait()
		assert.True(t, canceled)

		// A matching override must bypass both DNS paths.
		overrides, err := netconn.ParseResolves([]string{"origin.test:443:192.0.2.1"})
		require.NoError(t, err)
		_, hint, err = resolveFullAuto(t.Context(), "origin.test", 443, overrides, lookupHint, nil)
		require.NoError(t, err)
		assert.Equal(t, hintSkipped, hint)
	})
}

type waitForHintResolver struct {
	received <-chan struct{}
}

func (r waitForHintResolver) LookupNetIP(ctx context.Context, _, _ string) ([]netip.Addr, error) {
	select {
	case <-r.received:
		return []netip.Addr{netip.MustParseAddr("192.0.2.1")}, nil
	case <-ctx.Done():
		return nil, fmt.Errorf("wait for DNS query: %w", ctx.Err())
	}
}

func TestFullAutoHintDoesNotTraceResolverDial(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	server, err := (&net.ListenConfig{}).ListenPacket(ctx, "udp4", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, server.Close()) })
	received := make(chan struct{})
	go func() {
		var packet [512]byte
		if _, _, err := server.ReadFrom(packet[:]); err == nil {
			close(received)
		}
	}()
	lookupIP := waitForHintResolver{received: received}.LookupNetIP
	lookupHint := func(ctx context.Context, _ string, _ uint16) (bool, error) {
		conn, err := (&net.Dialer{}).DialContext(ctx, "udp", server.LocalAddr().String())
		if err != nil {
			return false, fmt.Errorf("dial hint resolver: %w", err)
		}
		defer func() { assert.NoError(t, conn.Close()) }()
		if _, err := conn.Write([]byte("hint")); err != nil {
			return false, fmt.Errorf("write hint query: %w", err)
		}
		<-ctx.Done()
		return false, ctx.Err()
	}
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{ConnectStart: func(string, string) { t.Error("the resolver is not an HTTP endpoint") }})
	_, hint, err := resolveFullAuto(ctx, "origin.test", 443, nil, lookupHint, lookupIP)
	require.NoError(t, err)
	require.Equal(t, hintLate, hint)
}

func TestFullAutoSkipsUnrequestedAndLocalHints(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		ips := []netip.Addr{netip.MustParseAddr("127.0.0.1")}
		lookupIP := fullAutoResolver{ips: ips}.LookupNetIP
		lookupHint := func(context.Context, string, uint16) (bool, error) {
			t.Error("unexpected direct HTTPS query")
			return false, syscall.ECONNREFUSED
		}
		targets, hint, err := resolveFullAuto(t.Context(), "origin.test", 443, nil, nil, lookupIP)
		require.NoError(t, err)
		assert.Equal(t, hintDisabled, hint)
		assert.Equal(t, []netip.AddrPort{netip.MustParseAddrPort("127.0.0.1:443")}, targets)
		for _, host := range []string{"printer", "printer.", "printer.local.", "printer.localhost", "localhost", "127.0.0.1", "::1"} {
			_, hint, err = resolveFullAuto(t.Context(), host, 443, nil, lookupHint, lookupIP)
			require.NoError(t, err)
			assert.Equal(t, hintSkipped, hint)
		}
	})
}

func TestFullAutoDNSAnswerIgnoresLiteralOverride(t *testing.T) {
	t.Parallel()
	server := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(server.Close)
	target := netip.MustParseAddrPort(server.Listener.Addr().String())
	// Only a URL with this literal IP should match the override.
	overrides, err := netconn.ParseResolves([]string{target.String() + ":127.0.0.2"})
	require.NoError(t, err)
	transport := fullAutoTransport{
		options: Options{Mode: FullAuto, Resolver: overrides},
	}
	client, ok := server.Client().Transport.(*http.Transport)
	require.True(t, ok)
	config := client.TLSClientConfig.Clone()
	config.ServerName = target.Addr().String()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	authority := net.JoinHostPort("origin.test", strconv.Itoa(int(target.Port())))
	route, err := transport.tcpRoute(ctx, authority, config, []netip.AddrPort{target})
	require.NoError(t, err)
	require.NoError(t, route.close())
}

func TestFullAutoFallsBackDuringStalledTLS(t *testing.T) {
	t.Parallel()
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(server.Close)
	localhost := netip.MustParseAddrPort(server.Listener.Addr().String())
	other := netip.AddrPortFrom(netip.IPv6Loopback(), localhost.Port())
	stalled, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp6", other.String())
	if err != nil {
		t.Skipf("dual-stack loopback unavailable: %v", err)
	}
	t.Cleanup(func() { assert.NoError(t, stalled.Close()) })
	// The kernel accepts the first TCP connection, but TLS never replies.
	configured, ok := server.Client().Transport.(*http.Transport)
	require.True(t, ok)
	config := configured.TLSClientConfig.Clone()
	config.ServerName = localhost.Addr().String()
	transport := fullAutoTransport{options: Options{Mode: FullAuto}}
	authority := net.JoinHostPort("test.invalid", strconv.Itoa(int(localhost.Port())))
	traceFullAutoFamilyRace(t, authority, func(ctx context.Context) (*negotiatedRoute, error) {
		return transport.tcpRoute(ctx, authority, config, []netip.AddrPort{other, localhost})
	})
}

func TestFullAutoAddressFamilyTiming(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		fail bool
		want time.Duration
	}{
		{name: "stalled", want: 250 * time.Millisecond},
		{name: "refused", fail: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				primary := netip.MustParseAddrPort("192.0.2.1:443")
				alternate := netip.MustParseAddrPort("[2001:db8::1]:443")
				start := time.Now()
				var canceled bool
				dial := func(ctx context.Context, addr netip.AddrPort) (*netip.AddrPort, error) {
					if addr == primary {
						if tc.fail {
							return nil, syscall.ECONNREFUSED
						}
						<-ctx.Done()
						canceled = true
						return nil, ctx.Err()
					}
					return &addr, nil
				}
				conn, err := netconn.DialFamilies(t.Context(), []netip.AddrPort{primary, alternate}, dial, func(*netip.AddrPort) error { return nil })
				require.NoError(t, err)
				require.Equal(t, &alternate, conn)
				assert.Equal(t, tc.want, time.Since(start))
				assert.Equal(t, !tc.fail, canceled)
			})
		})
	}
}

func TestFullAutoQUICFamilyTrace(t *testing.T) {
	t.Parallel()
	// Leave IPv6 silent. The canceled QUIC handshake must not overwrite
	// the selected IPv4 session's TLS state or handshake interval.
	stalled, err := (&net.ListenConfig{}).ListenPacket(t.Context(), "udp6", "[::1]:0")
	if err != nil {
		t.Skipf("IPv6 loopback unavailable: %v", err)
	}
	t.Cleanup(func() { assert.NoError(t, stalled.Close()) })
	udp, err := (&net.ListenConfig{}).ListenPacket(t.Context(), "udp4", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, udp.Close()) })
	handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	identity := httptest.NewTLSServer(handler)
	t.Cleanup(identity.Close)
	server := &http3.Server{Handler: handler, TLSConfig: identity.TLS.Clone()}
	done := make(chan error, 1)
	go func() { done <- server.Serve(udp) }()
	t.Cleanup(func() {
		assert.NoError(t, server.Close())
		assert.ErrorIs(t, <-done, http.ErrServerClosed)
	})
	transport, ok := identity.Client().Transport.(*http.Transport)
	require.True(t, ok)
	config := transport.TLSClientConfig.Clone()
	config.ServerName = "127.0.0.1"
	targets := []netip.AddrPort{netip.MustParseAddrPort(stalled.LocalAddr().String()), netip.MustParseAddrPort(udp.LocalAddr().String())}
	full := fullAutoTransport{options: Options{Mode: FullAuto}}
	address := udp.LocalAddr().String()
	view := traceFullAutoFamilyRace(t, address, func(ctx context.Context) (*negotiatedRoute, error) {
		return full.quicRoute(ctx, address, config, targets)
	})
	require.NotEmpty(t, view.VerifiedChains)
	assert.Equal(t, "h3", view.NegotiatedProtocol)
}

func traceFullAutoFamilyRace(t *testing.T, address string, dial routeDial) tls.ConnectionState {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	type interval struct{ start, end time.Time }
	var mu sync.Mutex
	intervals := make(map[string]interval)
	var attempts []string
	var selected string
	var state tls.ConnectionState
	ctx = WithHooks(ctx, Hooks{Handshake: func(_, addr string, start time.Time, _ error) {
		mu.Lock()
		defer mu.Unlock()
		intervals[addr] = interval{start, time.Now()}
	}})
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		ConnectStart: func(_, addr string) { mu.Lock(); defer mu.Unlock(); attempts = append(attempts, addr) },
		GotConn: func(info httptrace.GotConnInfo) {
			mu.Lock()
			defer mu.Unlock()
			selected = info.Conn.RemoteAddr().String()
		},
		TLSHandshakeDone: func(s tls.ConnectionState, _ error) { mu.Lock(); defer mu.Unlock(); state = s },
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+address, http.NoBody)
	require.NoError(t, err)
	route, err := dial(ctx)
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, route.close()) })
	response, err := route.RoundTrip(req)
	require.NoError(t, err)
	require.NoError(t, response.Body.Close())
	mu.Lock()
	defer mu.Unlock()
	require.Len(t, attempts, 2)
	assert.NotEqual(t, attempts[0], selected)
	assert.Equal(t, attempts[1], selected)
	// Serial fallback could also succeed within the deadline. The second
	// handshake must start while the first is still waiting for a reply.
	first, second := intervals[attempts[0]], intervals[attempts[1]]
	require.NotZero(t, first.start)
	assert.WithinRange(t, second.start, first.start, first.end)
	return state
}

func TestConcurrentFullAutoRequests(t *testing.T) {
	t.Parallel()
	server := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(server.Close)
	tcp, ok := server.Client().Transport.(*http.Transport)
	require.True(t, ok)
	transport, err := New(t.Context(), Options{Mode: FullAuto, TLSConfig: tcp.TLSClientConfig, Timeout: 5 * time.Second})
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, transport.Close()) })
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, server.URL, http.NoBody)
			if err != nil {
				t.Errorf("new request: %v", err)
				return
			}
			resp, err := transport.RoundTrip(req)
			if err != nil {
				t.Errorf("round trip: %v", err)
				return
			}
			assert.Equal(t, http.StatusNotFound, resp.StatusCode)
			assert.NoError(t, resp.Body.Close())
		})
	}
	wg.Wait()
}

func TestFullAutoKeepsWinnerOnDiscardFailure(t *testing.T) {
	t.Parallel()
	const origin = "example.test:443"
	winner := &negotiatedRoute{}
	transport := fullAutoTransport{direct: map[string]*negotiatedRoute{origin: winner}}
	var discarded int
	loser := &negotiatedRoute{close: func() error {
		discarded++
		return syscall.ECONNRESET
	}}

	route, err := transport.installRoute(origin, loser)
	require.NoError(t, err)
	assert.Same(t, winner, route)
	assert.Equal(t, 1, discarded)
}

func TestFullAutoRejectsLateRoute(t *testing.T) {
	t.Parallel()
	transport := fullAutoTransport{
		fallback: netconn.WithEnvironmentProxy(&http.Transport{}),
		direct:   make(map[string]*negotiatedRoute),
	}
	var discarded int
	late := &negotiatedRoute{close: func() error { discarded++; return nil }}
	// Complete another negotiation while Close is releasing the first pool.
	transport.direct["first.test:443"] = &negotiatedRoute{close: func() error {
		route, err := transport.installRoute("second.test:443", late)
		require.ErrorIs(t, err, net.ErrClosed)
		assert.Nil(t, route)
		return nil
	}}
	require.NoError(t, transport.Close())
	assert.Equal(t, 1, discarded)
	_, err := transport.route(httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://localhost/", nil))
	require.ErrorIs(t, err, net.ErrClosed)
}
