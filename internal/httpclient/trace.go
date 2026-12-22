package httpclient

import (
	"context"
	"time"
)

// Hooks supplements httptrace with the result of discovery and individual
// handshake intervals. Concurrent attempts may invoke Handshake concurrently.
type Hooks struct {
	Hint      func(string)
	Handshake func(network, address string, start time.Time, err error)
}

type hooksKey struct{}

// WithHooks attaches negotiation diagnostics to an individual request.
func WithHooks(ctx context.Context, hooks Hooks) context.Context {
	return context.WithValue(ctx, hooksKey{}, hooks)
}

func traceHTTP3Hint(ctx context.Context, hint http3Hint) {
	if h, ok := ctx.Value(hooksKey{}).(Hooks); ok && h.Hint != nil {
		h.Hint(string(hint))
	}
}

func traceHandshake(ctx context.Context, network, address string, start time.Time, err error) {
	if h, ok := ctx.Value(hooksKey{}).(Hooks); ok && h.Handshake != nil {
		h.Handshake(network, address, start, err)
	}
}
