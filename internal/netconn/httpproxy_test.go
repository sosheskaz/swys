package netconn

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var errProxyDial = errors.New("proxy dial observed")

func TestHTTPSProxyRoutesShareConnectionsWithinTheirTLSPolicy(t *testing.T) {
	t.Parallel()

	// The dial witness covers the standard proxy port and address overrides
	// without opening a socket or resolving the fixture hostname.
	transport := WithEnvironmentProxy(&http.Transport{
		DialContext: func(_ context.Context, _, address string) (net.Conn, error) {
			assert.Equal(t, "proxy.example:443", address)
			return nil, errProxyDial
		},
		TLSClientConfig: &tls.Config{
			ServerName: "service.example", InsecureSkipVerify: true, RootCAs: x509.NewCertPool(),
			Certificates: []tls.Certificate{{}},
		},
	})
	t.Cleanup(transport.CloseIdleConnections)
	proxy := &url.URL{Scheme: "https", Host: "proxy.example"}
	forward := transport.viaProxy(proxy, "http")
	tunnel := transport.viaProxy(proxy, "https")
	assert.Same(t, forward, transport.viaProxy(proxy, "http"))
	assert.Same(t, tunnel, transport.viaProxy(proxy, "https"))
	assert.NotSame(t, forward, tunnel)
	assert.Empty(t, forward.TLSClientConfig.ServerName, "net/http supplies the proxy name")
	assert.Nil(t, forward.TLSClientConfig.RootCAs, "use system trust")
	assert.False(t, forward.TLSClientConfig.InsecureSkipVerify)
	assert.Empty(t, forward.TLSClientConfig.Certificates)

	request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://service.example/", http.NoBody)
	require.NoError(t, err)
	response, err := tunnel.RoundTrip(request)
	if response != nil {
		require.NoError(t, response.Body.Close())
	}
	require.ErrorIs(t, err, errProxyDial)
}
