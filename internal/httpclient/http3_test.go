package httpclient

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/http/httptrace"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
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
		assert.Empty(t, route.pending)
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
	first, cancel := context.WithCancel(t.Context())
	result := make(chan error, 1)
	go func() { result <- request(first) }()
	t.Cleanup(func() {
		cancel()
		assert.ErrorIs(t, <-result, context.Canceled)
	})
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
	assert.Contains(t, err.Error(), "no QUIC response from "+endpoint)
	assert.EqualValues(t, 1, starts.Load())
	assert.Zero(t, finishes.Load(), "a waiter's deadline must not end the original dial")
	assert.Empty(t, result)
}
