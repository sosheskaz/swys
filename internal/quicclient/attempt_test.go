package quicclient_test

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/qlog"
	"github.com/quic-go/quic-go/qlogwriter"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sosheskaz/swys/internal/quicclient"
)

func TestAttemptObservesOnlyQUICResponses(t *testing.T) {
	t.Parallel()
	target := netip.MustParseAddrPort("127.0.0.1:443")
	base := new(quic.Config)
	attempt := &quicclient.Attempt{Start: time.Now(), Target: target}
	trace := attempt.Observe(base).Tracer(t.Context(), true, quic.ConnectionID{})
	require.Nil(t, base.Tracer)
	producer := trace.AddProducer()
	require.NotNil(t, producer)
	producer.RecordEvent(qlog.PacketDropped{})
	producer.RecordEvent(qlog.PacketSent{})
	silent := attempt.Diagnose(context.DeadlineExceeded)
	require.ErrorContains(t, silent, "no QUIC response from "+target.String())
	require.ErrorIs(t, silent, context.DeadlineExceeded)
	assert.Same(t, silent, attempt.Diagnose(silent))
	assert.Equal(t, context.Canceled, attempt.Diagnose(context.Canceled))
	producer.RecordEvent(qlog.VersionNegotiationReceived{})
	require.NoError(t, producer.Close())
	assert.Nil(t, trace.AddProducer(), "HTTP/3 does not need another event stream")
	require.ErrorContains(t, attempt.Diagnose(context.DeadlineExceeded), "received QUIC traffic")
	require.ErrorContains(t, silent, "no QUIC response")
}

func TestAttemptPreservesOtherTrace(t *testing.T) {
	t.Parallel()
	for _, disabled := range []bool{true, false} {
		other := &countingTrace{disabled: disabled}
		base := &quic.Config{Tracer: func(context.Context, bool, quic.ConnectionID) qlogwriter.Trace { return other }}
		attempt := &quicclient.Attempt{Start: time.Now(), Target: netip.MustParseAddrPort("[::1]:443")}
		trace := attempt.Observe(base).Tracer(t.Context(), true, quic.ConnectionID{})
		producer := trace.AddProducer()
		require.NotNil(t, producer)
		producer.RecordEvent(qlog.PacketReceived{})
		producer.RecordEvent(qlog.PacketSent{})
		require.NoError(t, producer.Close())
		require.ErrorContains(t, attempt.Diagnose(context.DeadlineExceeded), "received QUIC traffic from [::1]:443")
		if disabled {
			assert.Nil(t, trace.AddProducer())
			continue
		}
		assert.Equal(t, 2, other.events)
		assert.Equal(t, 1, other.closed)
		assert.Same(t, other, trace.AddProducer())
	}
}

type countingTrace struct {
	events, closed int
	disabled       bool
}

func (t *countingTrace) AddProducer() qlogwriter.Recorder {
	if t.disabled {
		return nil
	}
	return t
}

func (t *countingTrace) RecordEvent(qlogwriter.Event) { t.events++ }
func (t *countingTrace) Close() error                 { t.closed++; return nil }
