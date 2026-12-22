package quicclient_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/stretchr/testify/require"

	"github.com/sosheskaz/swys/internal/quicclient"
)

func TestResolveNamedUDPService(t *testing.T) {
	t.Parallel()
	targets, override, err := quicclient.Resolve(t.Context(), "127.0.0.1:domain", nil, nil)
	require.NoError(t, err)
	require.False(t, override)
	require.Equal(t, []netip.AddrPort{netip.MustParseAddrPort("127.0.0.1:53")}, targets)
}

func TestQUICHandshakeWithoutDeadline(t *testing.T) {
	t.Parallel()
	base := &quic.Config{KeepAlivePeriod: 10 * time.Second}
	opts := quicclient.HandshakeConfig(t.Context(), base)
	require.Greater(t, opts.HandshakeIdleTimeout, 365*24*time.Hour)
	require.Greater(t, 2*opts.HandshakeIdleTimeout, opts.HandshakeIdleTimeout)
	require.Equal(t, base.KeepAlivePeriod, opts.KeepAlivePeriod)
	require.Zero(t, base.HandshakeIdleTimeout)
}

func TestPeerStreamLimits(t *testing.T) {
	t.Parallel()
	identity := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(identity.Close)
	tcp, ok := identity.Client().Transport.(*http.Transport)
	require.True(t, ok)
	for _, alpn := range []string{"h3", "doq"} {
		t.Run(alpn, func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			server := identity.TLS.Clone()
			server.NextProtos = []string{alpn}
			listener, err := quic.ListenAddr("127.0.0.1:0", server, nil)
			require.NoError(t, err)
			defer func() { require.NoError(t, listener.Close()) }()
			config := tcp.TLSClientConfig.Clone()
			config.NextProtos = []string{alpn}
			config.ServerName = "127.0.0.1"
			_, closeSession, err := quicclient.Dial(ctx, listener.Addr().String(), config, nil)
			require.NoError(t, err)
			defer func() { require.NoError(t, closeSession()) }()
			peer, err := listener.Accept(ctx)
			require.NoError(t, err)
			if alpn == "h3" {
				for range 3 {
					_, err = peer.OpenUniStream()
					require.NoError(t, err)
				}
				return
			}
			_, err = peer.OpenUniStream()
			require.ErrorIs(t, err, &quic.StreamLimitReachedError{})
			_, err = peer.OpenStream()
			require.ErrorIs(t, err, &quic.StreamLimitReachedError{})
		})
	}
}
