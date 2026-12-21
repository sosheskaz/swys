package http

import (
	"context"
	"fmt"
	"net/http/httptrace"

	"github.com/sosheskaz/swys/internal/netconn"
)

type httpResolver = netconn.Resolver

func parseHTTPResolves(values []string) (httpResolver, error) {
	resolver, err := netconn.ParseResolves(values)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidFlags, err)
	}
	return resolver, nil
}

// A direct resolver lookup inherits the request's cancellation and deadline,
// but its own socket dials are not connection attempts to the HTTP origin.
type dnsLookupContext struct{ context.Context } //nolint:containedctx // Implements context.Context only for the duration of a lookup.

// Value strips both the HTTP trace and the underlying network hooks.
func (dnsLookupContext) Value(any) any { return nil }

func httpLookupContext(ctx context.Context) context.Context {
	trace := httptrace.ContextClientTrace(ctx)
	if trace == nil {
		return ctx
	}
	// WithClientTrace composes hooks. Start without the parent's trace
	// values so only the resolver's DNS timing callbacks are inherited.
	return httptrace.WithClientTrace(dnsLookupContext{ctx}, &httptrace.ClientTrace{
		DNSStart: trace.DNSStart,
		DNSDone:  trace.DNSDone,
	})
}
