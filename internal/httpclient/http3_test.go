package httpclient

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sosheskaz/swys/internal/quicclient"
)

func TestSharedHTTP3HandshakeDeadline(t *testing.T) {
	t.Parallel()
	peer, err := (&net.ListenConfig{}).ListenPacket(t.Context(), "udp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, peer.Close()) })
	route, err := openHTTP3Route(t.Context(), &tls.Config{MinVersion: tls.VersionTLS13}, nil, Options{})
	require.NoError(t, err)
	t.Cleanup(func() {
		assert.NoError(t, route.Close())
	})
	endpoint := peer.LocalAddr().String()
	var starts, finishes atomic.Int32
	request := func(ctx context.Context) error {
		trace := &httptrace.ClientTrace{
			ConnectStart: func(_, _ string) { starts.Add(1) },
			ConnectDone:  func(_, _ string, _ error) { finishes.Add(1) },
		}
		req, err := http.NewRequestWithContext(httptrace.WithClientTrace(ctx, trace), http.MethodGet, "https://"+endpoint, http.NoBody)
		if err != nil {
			return fmt.Errorf("build request: %w", err)
		}
		resp, err := route.RoundTrip(req)
		if resp != nil {
			return resp.Body.Close()
		}
		return err
	}
	first, cancel := context.WithCancelCause(t.Context())
	result := make(chan error, 1)
	go func() { result <- request(first) }()
	t.Cleanup(func() { cancel(context.Canceled) })
	require.NoError(t, peer.SetDeadline(time.Now().Add(3*time.Second)))
	_, client, err := peer.ReadFrom(make([]byte, 1500))
	require.NoError(t, err)
	// A datagram on the right socket is insufficient evidence of a QUIC response.
	_, err = peer.WriteTo([]byte("not QUIC"), client)
	require.NoError(t, err)
	second, stop := context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer stop()
	err = request(second)
	require.ErrorIs(t, err, context.DeadlineExceeded)
	assert.NotErrorAs(t, err, new(*quicclient.HandshakeTimeoutError))
	assert.EqualValues(t, 1, starts.Load())
	assert.Zero(t, finishes.Load(), "a waiter's deadline must not end the original dial")
	assert.Empty(t, result)

	cancel(context.DeadlineExceeded)
	select {
	case err = <-result:
		require.ErrorIs(t, err, context.DeadlineExceeded)
		assert.Contains(t, err.Error(), "no QUIC response from "+endpoint)
		assert.EqualValues(t, 1, finishes.Load())
	case <-time.After(3 * time.Second):
		t.Fatal("dial owner did not return")
	}
}

func TestHTTP3ReplacementDialDoesNotReportEarlierTimeout(t *testing.T) {
	t.Parallel()
	peer, err := (&net.ListenConfig{}).ListenPacket(t.Context(), "udp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, peer.Close()) })

	route, err := openHTTP3Route(t.Context(), &tls.Config{MinVersion: tls.VersionTLS13}, nil, Options{Timeout: time.Second})
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, route.Close()) })

	ctx, stop := context.WithTimeout(t.Context(), 5*time.Second)
	defer stop()
	var workers sync.WaitGroup
	wait := func(event <-chan struct{}) {
		t.Helper()
		select {
		case <-event:
		case <-ctx.Done():
			t.Fatal("timed out waiting for HTTP/3 trace hook")
		}
	}
	result := func(done <-chan error) error {
		t.Helper()
		select {
		case err := <-done:
			return err
		case <-ctx.Done():
			t.Fatal("timed out waiting for HTTP/3 request")
			return nil
		}
	}
	request := func(ctx context.Context, trace *httptrace.ClientTrace) <-chan error {
		t.Helper()
		req, err := http.NewRequestWithContext(httptrace.WithClientTrace(ctx, trace), http.MethodGet, "https://"+peer.LocalAddr().String(), http.NoBody)
		require.NoError(t, err)
		done := make(chan error, 1)
		workers.Go(func() {
			resp, err := route.RoundTrip(req)
			if resp != nil {
				err = resp.Body.Close()
			}
			done <- err
		})
		return done
	}
	firstDial := make(chan struct{})
	first := request(ctx, &httptrace.ClientTrace{ConnectStart: func(_, _ string) { close(firstDial) }})
	wait(firstDial)

	// Hold a request in GetConn while the first dial is active,
	// but before quic-go looks up the first dial in its pool.
	waiterAtLookup, resumeWaiter := make(chan struct{}), make(chan struct{})
	releaseWaiter := sync.OnceFunc(func() { close(resumeWaiter) })
	replacementAtStart, resumeReplacement := make(chan struct{}), make(chan struct{})
	defer func() {
		releaseWaiter()
		close(resumeReplacement)
		stop()
		workers.Wait()
	}()
	waiterCtx, cancelWaiter := context.WithCancelCause(ctx)
	defer cancelWaiter(context.Canceled)
	waiter := request(waiterCtx, &httptrace.ClientTrace{GetConn: func(string) {
		close(waiterAtLookup)
		<-resumeWaiter
	}})
	wait(waiterAtLookup)
	var timeout *quicclient.HandshakeTimeoutError
	err = result(first)
	require.ErrorAs(t, err, &timeout)
	assert.Contains(t, err.Error(), "no QUIC response from "+peer.LocalAddr().String())

	// The replacement has started, but has had no opportunity to send QUIC.
	replacementCtx, cancelReplacement := context.WithCancelCause(ctx)
	defer cancelReplacement(context.Canceled)
	replacementCtx, diagnose := WithSetupDiagnostics(replacementCtx)
	replacement := request(replacementCtx, &httptrace.ClientTrace{ConnectStart: func(_, _ string) {
		close(replacementAtStart)
		<-resumeReplacement
	}})
	wait(replacementAtStart)
	cause := fmt.Errorf("test request deadline: %w", context.DeadlineExceeded)
	cancelReplacement(cause)
	assert.Same(t, cause, diagnose(cause))
	err = result(replacement)
	require.ErrorIs(t, err, cause)
	assert.NotErrorAs(t, err, &timeout)

	cancelWaiter(cause)
	releaseWaiter()
	err = result(waiter)
	require.ErrorIs(t, err, cause)
	assert.NotErrorAs(t, err, &timeout)
}

func TestHTTP3HandshakeTimeoutEvidenceAcrossAddresses(t *testing.T) {
	t.Parallel()
	setup := new(handshakes)
	attempt := func(address string) *handshake {
		return &handshake{Attempt: &quicclient.Attempt{Start: time.Now(), Target: netip.MustParseAddrPort(address)}}
	}
	first := attempt("127.0.0.1:443")
	second := attempt("[::1]:443")
	setup.start(first)
	setup.done(first, first.Diagnose(context.DeadlineExceeded))
	setup.start(second)
	err := setup.timeout(context.DeadlineExceeded, false)
	require.ErrorIs(t, err, context.DeadlineExceeded)
	assert.Contains(t, err.Error(), "no QUIC response from 127.0.0.1:443")
	assert.Contains(t, err.Error(), "no QUIC response from [::1]:443")

	// A successful fallback makes earlier and still-pending attempts
	// irrelevant to deadlines racing with the connection handoff.
	fallback := attempt("127.0.0.2:443")
	setup.start(fallback)
	setup.done(fallback, nil)
	require.NoError(t, setup.timeout(context.DeadlineExceeded, false))
	setup.done(second, second.Diagnose(context.DeadlineExceeded))
	assert.NoError(t, setup.timeout(context.DeadlineExceeded, false))
}
