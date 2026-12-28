package quicclient

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/qlog"
	"github.com/quic-go/quic-go/qlogwriter"
)

// Attempt tracks one numeric dial, including retries and version negotiation.
type Attempt struct {
	Start    time.Time
	Target   netip.AddrPort
	received packetObservation
}

// Observe installs a per-dial recorder on a private copy of the configuration.
func (a *Attempt) Observe(config *quic.Config) *quic.Config {
	opts := config.Clone()
	tracer := opts.Tracer
	opts.Tracer = func(ctx context.Context, client bool, id quic.ConnectionID) qlogwriter.Trace {
		if tracer != nil {
			if next := tracer(ctx, client, id); next != nil {
				return &attemptTrace{next: next, received: &a.received}
			}
		}
		return &a.received
	}
	return opts
}

type attemptTrace struct {
	next     qlogwriter.Trace
	received *packetObservation
}

// AddProducer preserves the caller’s recorder and close lifecycle.
func (t *attemptTrace) AddProducer() qlogwriter.Recorder {
	next := t.next.AddProducer()
	if next == nil {
		return t.received.AddProducer()
	}
	if t.received.Load() {
		return next
	}
	return &attemptRecorder{Recorder: next, received: t.received}
}

type attemptRecorder struct {
	qlogwriter.Recorder
	received *packetObservation
}

// RecordEvent also forwards the original event unchanged.
func (r *attemptRecorder) RecordEvent(event qlogwriter.Event) {
	r.received.RecordEvent(event)
	r.Recorder.RecordEvent(event)
}

// quic-go keeps the recorder for the lifetime of the connection. Keep only
// the first response bit, without encoding or retaining any packet data.
type packetObservation struct{ atomic.Bool }

// AddProducer stops requesting events once a response was observed.
func (p *packetObservation) AddProducer() qlogwriter.Recorder {
	// HTTP/3 asks for a separate producer after the QUIC handshake.
	if p.Load() {
		return nil
	}
	return p
}

// Close has no resources to release.
func (*packetObservation) Close() error { return nil }

// RecordEvent ignores dropped packets and unrelated events.
func (p *packetObservation) RecordEvent(event qlogwriter.Event) {
	if p.Load() {
		return
	}
	switch event.(type) {
	case qlog.PacketReceived, qlog.VersionNegotiationReceived:
		p.Store(true)
	}
}

// HandshakeTimeoutError distinguishes an observed setup deadline from other
// deadlines that a caller might see while using an established connection.
type HandshakeTimeoutError struct {
	cause   error
	message string
}

func (e *HandshakeTimeoutError) Error() string { return e.message }
func (e *HandshakeTimeoutError) Unwrap() error { return e.cause }

// Diagnose annotates only deadlines reached during this handshake.
func (a *Attempt) Diagnose(err error) error {
	if !errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	if _, ok := errors.AsType[*HandshakeTimeoutError](err); ok {
		return err
	}
	elapsed := time.Since(a.Start)
	if elapsed >= time.Millisecond {
		elapsed = elapsed.Round(time.Millisecond)
	}
	var message string
	if a.received.Load() {
		message = fmt.Sprintf("received QUIC traffic from %s, but the handshake did not complete within %s", a.Target, elapsed)
	} else {
		message = fmt.Sprintf("no QUIC response from %s within %s. The server may not offer QUIC, or UDP may be blocked", a.Target, elapsed)
	}
	return &HandshakeTimeoutError{cause: err, message: message}
}
