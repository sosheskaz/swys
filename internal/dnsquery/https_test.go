package dnsquery_test

import (
	"context"
	"testing"

	externalDNS "codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/svcb"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sosheskaz/swys/internal/dnsquery"
)

func TestAdvertisesHTTP3OnNonstandardPort(t *testing.T) {
	t.Parallel()

	var attempts []dnsquery.Transport
	deps := dnsquery.Dependencies{
		ConfiguredServers: func() ([]string, error) { return []string{"192.0.2.1"}, nil },
		PlaintextExchange: func(_ context.Context, q *externalDNS.Msg, transport dnsquery.Transport, server string) (*externalDNS.Msg, error) {
			attempts = append(attempts, transport)
			require.Equal(t, "192.0.2.1:53", server)
			require.Equal(t, "_8443._https.example.test.", q.Question[0].Header().Name)
			require.IsType(t, &externalDNS.HTTPS{}, q.Question[0])
			response := replyFor(q)
			if transport == dnsquery.TransportUDP {
				response.Truncated = true
				return response, nil
			}
			rr := new(externalDNS.HTTPS)
			rr.Hdr = *q.Question[0].Header()
			rr.Priority, rr.Target = 1, "EXAMPLE.test."
			rr.Value = []svcb.Pair{
				&svcb.MANDATORY{Key: []uint16{svcb.KeyAlpn, svcb.KeyPort}},
				&svcb.ALPN{Alpn: []string{"h2", "h3"}},
				&svcb.PORT{Port: 8443},
			}
			response.Answer = []externalDNS.RR{rr}
			require.NoError(t, response.Pack())
			reply := &externalDNS.Msg{Data: response.Data}
			require.NoError(t, reply.Unpack())
			return reply, nil
		},
	}
	h3, err := dnsquery.AdvertisesHTTP3(t.Context(), "example.test", 8443, deps)
	require.NoError(t, err)
	assert.True(t, h3)
	assert.Equal(t, []dnsquery.Transport{dnsquery.TransportUDP, dnsquery.TransportTCP}, attempts)
}

func TestAdvertisesHTTP3RequiresUsableOriginRecord(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		change func(*externalDNS.Msg, *externalDNS.HTTPS)
		name   string
		want   bool
	}{
		{name: "origin", want: true},
		{name: "no answers", change: func(m *externalDNS.Msg, _ *externalDNS.HTTPS) { m.Answer = nil }},
		{name: "negative reply", change: func(m *externalDNS.Msg, _ *externalDNS.HTTPS) { m.Rcode = externalDNS.RcodeNameError }},
		{name: "unrelated", change: func(_ *externalDNS.Msg, r *externalDNS.HTTPS) { r.Hdr.Name = "other.test." }},
		{name: "alias", change: func(_ *externalDNS.Msg, r *externalDNS.HTTPS) { r.Priority = 0 }},
		{name: "alternate target", change: func(_ *externalDNS.Msg, r *externalDNS.HTTPS) { r.Target = "other.test." }},
		{name: "alternate port", change: func(_ *externalDNS.Msg, r *externalDNS.HTTPS) {
			r.Value = append(r.Value, &svcb.PORT{Port: 8443})
		}},
		{name: "draft ALPN", change: func(_ *externalDNS.Msg, r *externalDNS.HTTPS) {
			r.Value = []svcb.Pair{&svcb.ALPN{Alpn: []string{"h3-29"}}}
		}},
		// RFC 9460 §2.2 requires ascending keys; this depends on mapping each pair to its key.
		{name: "out-of-order parameters", change: func(_ *externalDNS.Msg, r *externalDNS.HTTPS) {
			r.Value = []svcb.Pair{&svcb.PORT{Port: 443}, r.Value[0]}
		}},
		{name: "duplicate parameter", change: func(_ *externalDNS.Msg, r *externalDNS.HTTPS) { r.Value = append(r.Value, r.Value[0]) }},
		{name: "missing mandatory parameter", change: func(_ *externalDNS.Msg, r *externalDNS.HTTPS) {
			r.Value = append([]svcb.Pair{&svcb.MANDATORY{Key: []uint16{svcb.KeyPort}}}, r.Value...)
		}},
		{name: "unsupported mandatory parameter", change: func(_ *externalDNS.Msg, r *externalDNS.HTTPS) {
			r.Value = []svcb.Pair{&svcb.MANDATORY{Key: []uint16{65000}}, r.Value[0], &svcb.LOCAL{KeyCode: 65000}}
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			deps := dnsquery.Dependencies{
				ConfiguredServers: func() ([]string, error) { return []string{"192.0.2.1"}, nil },
				PlaintextExchange: func(_ context.Context, q *externalDNS.Msg, _ dnsquery.Transport, _ string) (*externalDNS.Msg, error) {
					require.Equal(t, "example.test.", q.Question[0].Header().Name)
					response := replyFor(q)
					rr := new(externalDNS.HTTPS)
					rr.Hdr = *q.Question[0].Header()
					rr.Priority, rr.Target = 1, "."
					rr.Value = []svcb.Pair{&svcb.ALPN{Alpn: []string{"h3"}}}
					response.Answer = []externalDNS.RR{rr}
					if test.change != nil {
						test.change(response, rr)
					}
					return response, nil
				},
			}
			h3, err := dnsquery.AdvertisesHTTP3(t.Context(), "example.test.", 443, deps)
			require.NoError(t, err)
			assert.Equal(t, test.want, h3)
		})
	}
}

func TestAdvertisesHTTP3Cancellation(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	h3, err := dnsquery.AdvertisesHTTP3(ctx, "example.test", 443, dnsquery.Dependencies{
		ConfiguredServers: func() ([]string, error) { return []string{"192.0.2.1"}, nil },
		PlaintextExchange: func(attempt context.Context, _ *externalDNS.Msg, _ dnsquery.Transport, _ string) (*externalDNS.Msg, error) {
			cancel()
			return nil, attempt.Err()
		},
	})
	require.ErrorIs(t, err, context.Canceled)
	assert.False(t, h3)
}
