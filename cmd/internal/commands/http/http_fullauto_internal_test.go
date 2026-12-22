package http

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sosheskaz/swys/internal/httpclient"
)

func TestFullAutoTracesTCPReconnect(t *testing.T) {
	t.Parallel()
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Connection", "close")
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(server.Close)
	verified := make(chan time.Time, 2)
	transport, ok := server.Client().Transport.(*http.Transport)
	require.True(t, ok)
	config := transport.TLSClientConfig.Clone()
	config.VerifyConnection = func(tls.ConnectionState) error {
		select {
		case verified <- time.Now():
		default:
			t.Error("unexpected extra handshake")
		}
		return nil
	}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, server.URL, http.NoBody)
	require.NoError(t, err)
	routes, err := newHTTPRoutes(&httpOptions{httpVersion: httpclient.FullAuto, timeout: 5 * time.Second},
		&httpPreparedRequest{request: req, tlsConfig: config})
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, routes.Close()) })
	trace := newHTTPTrace()
	for i := range 2 {
		response, err := trace.roundTrip(req, routes)
		require.NoError(t, err)
		require.NoError(t, response.Body.Close())
		select {
		case at := <-verified:
			trace.mu.Lock()
			hop := trace.hops[i]
			assert.WithinRange(t, at, hop.tlsStart, hop.tlsDone)
			trace.mu.Unlock()
		default:
			t.Fatal("missing new TLS handshake")
		}
	}
}
