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

type setupObserver = atomic.Pointer[setupWatch]

type setupWatchKey struct{}

type setupWatch struct{ atomic.Pointer[handshakes] }

func (w *setupWatch) timeout(cause error, finishTrace bool) error {
	if w != nil {
		if setup := w.Load(); setup != nil {
			return setup.timeout(w, cause, finishTrace)
		}
	}
	return nil
}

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
		if detail := observer.Load().timeout(err, false); detail != nil {
			return fmt.Errorf("%w: %w", err, detail)
		}
		return err
	}
}

// The pending map holds one bucket for the next or current pooled dial.
// Requests that already hold a reference can outlive its map entry.
type handshakes struct {
	owner     atomic.Pointer[setupWatch]
	timeouts  error
	active    []*handshake
	waiters   int
	succeeded bool
	retired   bool
	mu        sync.Mutex
}

type handshake struct {
	*quicclient.Attempt
	finish func(error)
}

func (r *http3Route) track(address string) *handshakes {
	r.mu.Lock()
	defer r.mu.Unlock()
	setup := r.pending[address]
	if setup == nil {
		setup = new(handshakes)
		r.pending[address] = setup
	}
	setup.waiters++
	return setup
}

func (r *http3Route) release(address string, setup *handshakes) {
	r.mu.Lock()
	defer r.mu.Unlock()
	setup.waiters--
	if setup.waiters == 0 && setup.owner.Load() == nil && r.pending[address] == setup {
		delete(r.pending, address)
	}
}

func (r *http3Route) beginSetup(ctx context.Context, address string) *handshakes {
	owner, ok := ctx.Value(setupWatchKey{}).(*setupWatch)
	if !ok {
		// Fullauto preconnects through Dial before issuing a RoundTrip.
		owner = new(setupWatch)
		if observer := observerFromContext(ctx); observer != nil {
			observer.Store(owner)
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	setup := r.pending[address]
	if setup == nil || setup.owner.Load() != nil {
		setup = new(handshakes)
		r.pending[address] = setup
	}
	setup.owner.Store(owner)
	// GetConn runs before quic-go selects a pooled dial. A request that
	// starts a dial can rebind even if its earlier bucket was retired.
	owner.Store(setup)
	return setup
}

func (r *http3Route) retireSetup(address string, setup *handshakes) {
	r.mu.Lock()
	defer r.mu.Unlock()
	setup.mu.Lock()
	setup.retired = true
	setup.mu.Unlock()
	if r.pending[address] == setup {
		delete(r.pending, address)
	}
}

func (s *handshakes) start(h *handshake) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.active = append(s.active, h)
}

func (s *handshakes) done(h *handshake, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.active = slices.DeleteFunc(s.active, func(other *handshake) bool { return h == other })
	if err == nil {
		s.succeeded = true
		s.timeouts = nil
	}
	if _, ok := errors.AsType[*quicclient.HandshakeTimeoutError](err); ok && !s.succeeded {
		s.timeouts = errors.Join(s.timeouts, fmt.Errorf("QUIC handshake: %w", err))
	}
}

func (s *handshakes) timeout(watch *setupWatch, cause error, finishTrace bool) error {
	if !errors.Is(cause, context.DeadlineExceeded) {
		return nil
	}
	if _, ok := errors.AsType[*quicclient.HandshakeTimeoutError](cause); ok {
		return nil
	}
	owner := watch != nil && s.owner.Load() == watch
	s.mu.Lock()
	// A waiter may have recorded an origin before the pool evicted a
	// failed dial. Only the creator is known to have used a retired dial.
	if s.succeeded || (s.retired && !owner) {
		s.mu.Unlock()
		return nil
	}
	active, failures := slices.Clone(s.active), s.timeouts
	s.mu.Unlock()
	for _, h := range active {
		err := h.Diagnose(cause)
		if finishTrace && owner {
			h.finish(err)
		}
		failures = errors.Join(failures, fmt.Errorf("QUIC handshake: %w", err))
	}
	return failures
}
