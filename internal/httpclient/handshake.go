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
			return setup.timeout(cause, finishTrace)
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

// A dial may race address families or try several explicit targets.
type handshakes struct {
	timeouts  error
	active    []*handshake
	succeeded bool
	mu        sync.Mutex
}

type handshake struct {
	*quicclient.Attempt
	finish func(error)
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

func (s *handshakes) timeout(cause error, finishTrace bool) error {
	if !errors.Is(cause, context.DeadlineExceeded) {
		return nil
	}
	if _, ok := errors.AsType[*quicclient.HandshakeTimeoutError](cause); ok {
		return nil
	}
	s.mu.Lock()
	if s.succeeded {
		s.mu.Unlock()
		return nil
	}
	active, failures := slices.Clone(s.active), s.timeouts
	s.mu.Unlock()
	for _, h := range active {
		err := h.Diagnose(cause)
		if finishTrace {
			h.finish(err)
		}
		failures = errors.Join(failures, fmt.Errorf("QUIC handshake: %w", err))
	}
	return failures
}
