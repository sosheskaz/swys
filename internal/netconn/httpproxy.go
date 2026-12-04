package netconn

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"sync"
)

const httpsScheme = "https"

// HTTPTransport keeps origin TLS settings separate from HTTPS proxy handshakes.
type HTTPTransport struct {
	direct  *http.Transport
	proxies map[proxyRoute]*http.Transport
	mu      sync.Mutex
}

type proxyRoute struct {
	url    string
	tunnel bool
}

// WithEnvironmentProxy takes ownership of a new direct transport and honors
// HTTP_PROXY, HTTPS_PROXY, and NO_PROXY for every request, including redirects.
func WithEnvironmentProxy(direct *http.Transport) *HTTPTransport {
	direct.Proxy = nil
	return &HTTPTransport{direct: direct, proxies: make(map[proxyRoute]*http.Transport)}
}

// RoundTrip uses net/http's proxy protocol, connection pools, and origin TLS.
func (t *HTTPTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL == nil {
		return t.direct.RoundTrip(req) //nolint:wrapcheck // Let net/http validate the request and close its body.
	}
	proxy, err := http.ProxyFromEnvironment(req)
	if err != nil {
		if req.Body != nil {
			err = errors.Join(err, req.Body.Close())
		}
		return nil, fmt.Errorf("select HTTP proxy: %w", err)
	}
	transport := t.direct
	if proxy != nil {
		transport = t.viaProxy(proxy, req.URL.Scheme)
	}
	return transport.RoundTrip(req) //nolint:wrapcheck // Preserve net/http request errors.
}

func (t *HTTPTransport) viaProxy(proxy *url.URL, scheme string) *http.Transport {
	route := proxyRoute{url: proxy.String(), tunnel: proxy.Scheme == httpsScheme && scheme == httpsScheme}
	t.mu.Lock()
	defer t.mu.Unlock()
	if transport := t.proxies[route]; transport != nil {
		return transport
	}
	transport := t.direct.Clone()
	switch {
	case route.tunnel:
		// net/http normally uses TLSClientConfig twice. Authenticate the first
		// hop in DialContext, then let net/http send CONNECT on that stream and
		// perform the origin handshake with the original configuration.
		forward := *proxy
		forward.Scheme = "http"
		if forward.Port() == "" {
			forward.Host = net.JoinHostPort(forward.Hostname(), "443")
		}
		proxy = &forward
		transport.DialContext = t.dialTLSProxy
	case proxy.Scheme == httpsScheme:
		// A forward request has a single TLS peer, the proxy itself.
		transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
		transport.DialTLSContext = nil
		transport.DialTLS = nil //nolint:staticcheck // Clear the legacy origin TLS dialer as well.
	}
	transport.Proxy = http.ProxyURL(proxy)
	t.proxies[route] = transport
	return transport
}

func (t *HTTPTransport) dialTLSProxy(ctx context.Context, network, address string) (net.Conn, error) {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return nil, fmt.Errorf("split HTTPS proxy address: %w", err)
	}
	dial := t.direct.DialContext
	if dial == nil {
		dial = (&net.Dialer{}).DialContext
	}
	conn, err := dial(ctx, network, address)
	if err != nil {
		return nil, fmt.Errorf("dial HTTPS proxy: %w", err)
	}
	if timeout := t.direct.TLSHandshakeTimeout; timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	// net/http writes HTTP/1.1 CONNECT on this connection. The origin
	// negotiates its own protocol inside the tunnel.
	proxy := tls.Client(conn, &tls.Config{MinVersion: tls.VersionTLS12, ServerName: host, NextProtos: []string{"http/1.1"}})
	trace := httptrace.ContextClientTrace(ctx)
	if trace != nil && trace.TLSHandshakeStart != nil {
		trace.TLSHandshakeStart()
	}
	err = proxy.HandshakeContext(ctx)
	if trace != nil && trace.TLSHandshakeDone != nil {
		var state tls.ConnectionState
		if err == nil {
			state = proxy.ConnectionState()
		}
		trace.TLSHandshakeDone(state, err)
	}
	if err != nil {
		return nil, errors.Join(fmt.Errorf("TLS handshake with HTTPS proxy: %w", err), conn.Close())
	}
	return proxy, nil
}

// CloseIdleConnections releases idle connections on every route.
func (t *HTTPTransport) CloseIdleConnections() {
	t.direct.CloseIdleConnections()
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, transport := range t.proxies {
		transport.CloseIdleConnections()
	}
}
