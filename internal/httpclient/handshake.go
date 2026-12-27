package httpclient

import (
	"context"
	"errors"
	"fmt"
	"net/http/httptrace"
	"slices"
	"sync"
	"sync/atomic"

	"github.com/sosheskaz/swys/internal/quicclient"
)

type setupKey struct{}

type setupObserver = atomic.Pointer[handshakes]

func observerFromContext(ctx context.Context) *setupObserver {
	if observer, ok := ctx.Value(setupKey{}).(*setupObserver); ok {
		return observer
	}
	return nil
}

// WithSetupDiagnostics lets callers that race RoundTrip against their own
// deadline recover the QUIC evidence even if RoundTrip hasn't returned.
func WithSetupDiagnostics(ctx context.Context) (context.Context, func(error) error) {
	observer := new(setupObserver)
	ctx = context.WithValue(ctx, setupKey{}, observer)
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		GotConn: func(httptrace.GotConnInfo) { observer.Store(nil) },
	})
	return ctx, func(err error) error {
		if setup := observer.Load(); setup != nil {
			if detail := setup.timeout(nil, err); detail != nil {
				return fmt.Errorf("%w: %w", err, detail)
			}
		}
		return err
	}
}

// A pooled dial can outlive its first request. Each waiter and the dial
// hold a reference until they finish waiting or dialing, respectively.
type handshakes struct {
	lastTimeout error
	active      []*handshake
	users       int
	mu          sync.Mutex
}

type handshake struct {
	*quicclient.Attempt
	trace  *httptrace.ClientTrace
	finish func(error)
}

func (r *http3Route) track(address string, observer *setupObserver) *handshakes {
	r.mu.Lock()
	defer r.mu.Unlock()
	setup := r.pending[address]
	if setup == nil {
		setup = new(handshakes)
		r.pending[address] = setup
	}
	setup.users++
	if observer != nil {
		observer.Store(setup)
	}
	return setup
}

func (r *http3Route) release(address string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	setup := r.pending[address]
	setup.users--
	if setup.users == 0 {
		delete(r.pending, address)
	}
}

func (s *handshakes) start(h *handshake) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lastTimeout = nil
	s.active = append(s.active, h)
}

func (s *handshakes) done(h *handshake, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.active = slices.DeleteFunc(s.active, func(other *handshake) bool { return h == other })
	// The dial and the caller's own timer can expire together.
	s.lastTimeout = nil
	if _, ok := errors.AsType[*quicclient.HandshakeTimeoutError](err); ok && len(s.active) == 0 {
		s.lastTimeout = err
	}
}

func (s *handshakes) timeout(trace *httptrace.ClientTrace, cause error) error {
	if !errors.Is(cause, context.DeadlineExceeded) {
		return nil
	}
	if _, ok := errors.AsType[*quicclient.HandshakeTimeoutError](cause); ok {
		return nil
	}
	s.mu.Lock()
	active, last := slices.Clone(s.active), s.lastTimeout
	s.mu.Unlock()
	if len(active) == 0 && last != nil {
		return fmt.Errorf("QUIC handshake: %w", last)
	}
	var failures error
	for _, h := range active {
		err := h.Diagnose(cause)
		if trace != nil && h.trace == trace {
			h.finish(err)
		}
		failures = errors.Join(failures, fmt.Errorf("QUIC handshake: %w", err))
	}
	return failures
}
