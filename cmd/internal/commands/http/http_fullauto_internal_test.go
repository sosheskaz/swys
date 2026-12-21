package http

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	externalDNS "codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
	"codeberg.org/miekg/dns/svcb"
	"github.com/quic-go/quic-go/http3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sosheskaz/swys/internal/dnsquery"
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

type fullAutoResolver struct {
	dnsquery.SystemResolver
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
		deps := dnsquery.Dependencies{
			System:            fullAutoResolver{ips: ips},
			ConfiguredServers: func() ([]string, error) { return []string{"192.0.2.53"}, nil },
			PlaintextExchange: func(_ context.Context, q *externalDNS.Msg, _ dnsquery.Transport, _ string) (*externalDNS.Msg, error) {
				reply := dnsutil.SetReply(&externalDNS.Msg{MsgHeader: q.MsgHeader, Question: q.Question})
				record := new(externalDNS.HTTPS)
				record.Hdr = *q.Question[0].Header()
				record.Priority, record.Target = 1, "."
				record.Value = []svcb.Pair{&svcb.ALPN{Alpn: []string{"h3"}}}
				reply.Answer = []externalDNS.RR{record}
				return reply, nil
			},
		}
		targets, hint, err := resolveFullAuto(t.Context(), "origin.test", 443, nil, true, deps)
		require.NoError(t, err)
		assert.Equal(t, hintHTTP3, hint)
		assert.Equal(t, []netip.AddrPort{netip.MustParseAddrPort("192.0.2.1:443")}, targets)

		deps.PlaintextExchange = func(_ context.Context, q *externalDNS.Msg, _ dnsquery.Transport, _ string) (*externalDNS.Msg, error) {
			return dnsutil.SetReply(&externalDNS.Msg{MsgHeader: q.MsgHeader, Question: q.Question}), nil
		}
		_, hint, err = resolveFullAuto(t.Context(), "origin.test", 443, nil, true, deps)
		require.NoError(t, err)
		assert.Equal(t, hintNone, hint)

		deps.PlaintextExchange = func(context.Context, *externalDNS.Msg, dnsquery.Transport, string) (*externalDNS.Msg, error) {
			return nil, syscall.ECONNREFUSED
		}
		_, hint, err = resolveFullAuto(t.Context(), "origin.test", 443, nil, true, deps)
		require.NoError(t, err)
		assert.Equal(t, hintFailed, hint)

		var canceled bool
		deps.PlaintextExchange = func(ctx context.Context, _ *externalDNS.Msg, _ dnsquery.Transport, _ string) (*externalDNS.Msg, error) {
			<-ctx.Done()
			canceled = true
			return nil, ctx.Err()
		}
		start := time.Now()
		_, hint, err = resolveFullAuto(t.Context(), "origin.test", 443, nil, true, deps)
		require.NoError(t, err)
		assert.Equal(t, hintLate, hint)
		assert.Equal(t, time.Millisecond, time.Since(start))
		synctest.Wait()
		assert.True(t, canceled)

		// A matching override must bypass both DNS paths.
		overrides, err := netconn.ParseResolves([]string{"origin.test:443:192.0.2.1"})
		require.NoError(t, err)
		_, hint, err = resolveFullAuto(t.Context(), "origin.test", 443, overrides, true, dnsquery.Dependencies{})
		require.NoError(t, err)
		assert.Equal(t, hintSkipped, hint)
	})
}

func TestFullAutoTracesTCPReconnect(t *testing.T) {
	t.Parallel()
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Connection", "close")
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(server.Close)
	verified := make(chan time.Time, 2)
	transport, ok := server.Client().Transport.(*http.Transport)
	require.True(t, ok)
	config := transport.TLSClientConfig.Clone()
	config.VerifyConnection = func(tls.ConnectionState) error {
		select {
		case verified <- time.Now():
		default:
			t.Error("unexpected extra handshake")
		}
		return nil
	}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, server.URL, http.NoBody)
	require.NoError(t, err)
	routes, closeRoutes, err := newHTTPRoutes(&httpOptions{httpVersion: httpVersionFullAuto, timeout: 5 * time.Second},
		&httpPreparedRequest{request: req, tlsConfig: config})
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, closeRoutes()) })
	trace := newHTTPTrace()
	for i := range 2 {
		response, err := trace.roundTrip(req, routes)
		require.NoError(t, err)
		require.NoError(t, response.Body.Close())
		select {
		case at := <-verified:
			trace.mu.Lock()
			hop := trace.hops[i]
			assert.WithinRange(t, at, hop.tlsStart, hop.tlsDone)
			trace.mu.Unlock()
		default:
			t.Fatal("missing new TLS handshake")
		}
	}
}

type waitForHintResolver struct {
	dnsquery.SystemResolver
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
	deps := dnsquery.DefaultDependencies()
	deps.System = waitForHintResolver{received: received}
	deps.ConfiguredServers = func() ([]string, error) { return []string{server.LocalAddr().String()}, nil }
	trace := newHTTPTrace()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://origin.test", http.NoBody)
	require.NoError(t, err)
	resp, err := trace.roundTrip(req, httpRoundTripperFunc(func(req *http.Request) (*http.Response, error) {
		_, hint, err := resolveFullAuto(req.Context(), "origin.test", 443, nil, true, deps)
		traceHTTP3Hint(req.Context(), hint)
		return &http.Response{Body: http.NoBody}, err
	}))
	require.NoError(t, err)
	require.NoError(t, resp.Body.Close())
	require.Equal(t, "late", trace.views()[0].HTTP3Hint)
	require.Empty(t, trace.views()[0].Attempts, "the resolver is not an HTTP endpoint")
}

func TestFullAutoSkipsUnrequestedAndLocalHints(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		ips := []netip.Addr{netip.MustParseAddr("127.0.0.1")}
		deps := dnsquery.Dependencies{
			System: fullAutoResolver{ips: ips},
			ConfiguredServers: func() ([]string, error) {
				t.Error("unexpected direct HTTPS query")
				return nil, dnsquery.ErrNoConfiguredServer
			},
		}
		targets, hint, err := resolveFullAuto(t.Context(), "origin.test", 443, nil, false, deps)
		require.NoError(t, err)
		assert.Equal(t, hintDisabled, hint)
		assert.Equal(t, []netip.AddrPort{netip.MustParseAddrPort("127.0.0.1:443")}, targets)
		for _, host := range []string{"printer", "printer.", "printer.local.", "printer.localhost", "localhost", "127.0.0.1", "::1"} {
			_, hint, err = resolveFullAuto(t.Context(), host, 443, nil, true, deps)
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
		options:  &httpOptions{httpVersion: httpVersionFullAuto},
		prepared: &httpPreparedRequest{resolver: overrides},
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
	transport := fullAutoTransport{options: &httpOptions{httpVersion: httpVersionFullAuto}, prepared: &httpPreparedRequest{}}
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
				conn, err := dialHTTPFamilies(t.Context(), []netip.AddrPort{primary, alternate}, dial, func(*netip.AddrPort) error { return nil })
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
	full := fullAutoTransport{options: &httpOptions{httpVersion: httpVersionFullAuto}, prepared: &httpPreparedRequest{}}
	address := udp.LocalAddr().String()
	view := traceFullAutoFamilyRace(t, address, func(ctx context.Context) (*negotiatedRoute, error) {
		return full.quicRoute(ctx, address, config, targets)
	})
	require.NotNil(t, view.TLS)
	assert.True(t, view.TLS.Verified)
	assert.Equal(t, "h3", view.TLS.ALPN)
	assert.NotEmpty(t, view.TLS.Handshake)
}

func traceFullAutoFamilyRace(t *testing.T, address string, dial routeDial) httpTraceView {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+address, http.NoBody)
	require.NoError(t, err)
	trace := newHTTPTrace()
	response, err := trace.roundTrip(req, httpRoundTripperFunc(func(r *http.Request) (*http.Response, error) {
		route, err := dial(r.Context())
		if err != nil {
			return nil, err
		}
		t.Cleanup(func() { assert.NoError(t, route.close()) })
		return route.RoundTrip(r)
	}))
	require.NoError(t, err)
	require.NoError(t, response.Body.Close())
	views := trace.views()
	require.Len(t, views, 1)
	view := views[0]
	require.Len(t, view.Attempts, 2)
	assert.False(t, view.Attempts[0].Selected)
	assert.True(t, view.Attempts[1].Selected)

	// Serial fallback could also succeed within the deadline. The second
	// handshake must start while the first is still waiting for a reply.
	trace.mu.Lock()
	defer trace.mu.Unlock()
	attempts := trace.hops[0].connectAttempts
	require.NotZero(t, attempts[0].tlsStart)
	assert.WithinRange(t, attempts[1].tlsStart, attempts[0].tlsStart, attempts[0].tlsDone)
	return view
}
