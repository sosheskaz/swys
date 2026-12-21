package http

import (
	"context"
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	externalDNS "codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
	"codeberg.org/miekg/dns/svcb"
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
		resolver, hint, err := resolveFullAuto(t.Context(), "origin.test", 443, nil, deps)
		require.NoError(t, err)
		assert.True(t, hint)
		resolved, _, ok := resolver.Lookup("origin.test:443")
		assert.True(t, ok)
		assert.Equal(t, ips, resolved)

		var canceled bool
		deps.PlaintextExchange = func(ctx context.Context, _ *externalDNS.Msg, _ dnsquery.Transport, _ string) (*externalDNS.Msg, error) {
			<-ctx.Done()
			canceled = true
			return nil, ctx.Err()
		}
		start := time.Now()
		_, hint, err = resolveFullAuto(t.Context(), "origin.test", 443, nil, deps)
		require.NoError(t, err)
		assert.False(t, hint)
		assert.Equal(t, time.Millisecond, time.Since(start))
		synctest.Wait()
		assert.True(t, canceled)

		// A matching override must bypass both DNS paths.
		overrides := netconn.ResolvedHost("origin.test", 443, ips)
		_, hint, err = resolveFullAuto(t.Context(), "origin.test", 443, overrides, dnsquery.Dependencies{})
		require.NoError(t, err)
		assert.False(t, hint)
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
