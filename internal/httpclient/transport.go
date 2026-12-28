// Package httpclient selects and owns HTTP transports for outgoing requests.
package httpclient

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/sosheskaz/swys/internal/netconn"
)

// Available modes. Auto preserves TCP negotiation and FullAuto also tries QUIC.
const (
	Auto     = "auto"
	FullAuto = "fullauto"
	HTTP11   = "1.1"
	HTTP2    = "2"
	HTTP3    = "3"
)

var (
	errInvalidOptions = errors.New("invalid HTTP options")
	errDuplex         = errors.New("bidirectional HTTP requires HTTP/2 or HTTP/3")
	errHTTP2ALPN      = errors.New("HTTP/2 required but the server did not negotiate h2 via ALPN")
	errHTTP2Proxy     = errors.New("cleartext HTTP/2 cannot use a forward proxy; use NO_PROXY for a direct connection")
	errHTTP3Scheme    = errors.New("HTTP/3 requires HTTPS")
	errHTTP3Proxy     = errors.New("HTTP/3 cannot use a proxy; use NO_PROXY for a direct connection")
)

// Modes lists supported selections in CLI order.
func Modes() []string { return []string{Auto, FullAuto, HTTP11, HTTP2, HTTP3} }

// ValidateMode checks an explicit selection.
func ValidateMode(mode string) error {
	if !slices.Contains(Modes(), mode) {
		return fmt.Errorf("%w: --http must be one of %s", errInvalidOptions, strings.Join(Modes(), ", "))
	}
	return nil
}

// HintLookup reports an advisory HTTPS DNS record for this origin.
type HintLookup func(context.Context, string, uint16) (bool, error)

// Options controls transport setup. A nil Hint never sends advisory DNS queries.
type Options struct {
	TLSConfig              *tls.Config
	Resolver               netconn.Resolver
	Hint                   HintLookup
	Mode                   string
	Timeout                time.Duration
	MaxResponseHeaderBytes int64
	QUICInitialPacketSize  int
	RequireDuplex          bool
	DisableCompression     bool
}

func (o Options) tcpMode() string {
	if o.RequireDuplex {
		return HTTP2
	}
	return o.Mode
}

// Transport owns connection pools and any UDP sockets for one client.
type Transport struct {
	base  http.RoundTripper
	close func() error
	mode  string
}

// New builds a transport. The zero value of Options selects Auto.
func New(ctx context.Context, options Options) (*Transport, error) {
	if options.Mode == "" {
		options.Mode = Auto
	}
	if err := ValidateMode(options.Mode); err != nil {
		return nil, err
	}
	if options.RequireDuplex && options.Mode == HTTP11 {
		return nil, errDuplex
	}
	if options.TLSConfig == nil {
		options.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	} else {
		options.TLSConfig = options.TLSConfig.Clone()
	}
	if options.Mode == HTTP3 {
		route, err := openHTTP3Route(ctx, options.TLSConfig, options.Resolver, options)
		if err != nil {
			return nil, err
		}
		return &Transport{base: route, close: route.Close, mode: HTTP3}, nil
	}
	routes := netconn.WithEnvironmentProxy(newHTTPTransport(options, options.TLSConfig, options.Resolver))
	if options.Mode == FullAuto {
		full := &fullAutoTransport{fallback: routes, options: options, direct: make(map[string]*negotiatedRoute)}
		return &Transport{base: full, close: full.Close, mode: options.tcpMode()}, nil
	}
	return &Transport{base: routes, close: func() error { routes.CloseIdleConnections(); return nil }, mode: options.tcpMode()}, nil
}

// RoundTrip enforces the selected transport for every request, including redirects.
func (t *Transport) RoundTrip(req *http.Request) (*http.Response, error) {
	err := ValidateRoute(t.mode, req.URL)
	if err == nil && t.mode == HTTP3 && ReservedHTTP3Method(req.Method) {
		err = fmt.Errorf("%w: %s is reserved by the HTTP/3 transport", errInvalidOptions, req.Method)
	}
	if err != nil {
		if req.Body != nil {
			err = errors.Join(err, req.Body.Close())
		}
		return nil, err
	}
	return t.base.RoundTrip(req) //nolint:wrapcheck // Preserve transport errors.
}

// Close releases pools. Call it after all RoundTrip calls have returned
// and their response bodies have been closed.
func (t *Transport) Close() error { return t.close() }

// CanUseQUIC reports whether a request can use QUIC in this mode.
// Callers must use ValidateRoute separately for errors from a required mode.
func CanUseQUIC(mode string, req *http.Request) bool {
	var direct bool
	var err error
	switch mode {
	case HTTP3:
		direct, err = directHTTPS(req.URL)
	case FullAuto:
		direct, err = fullAutoDirectHTTPS(req)
	default:
		return false
	}
	return err == nil && direct
}

func directHTTPS(address *url.URL) (bool, error) {
	if address == nil || address.Scheme != "https" {
		return false, nil
	}
	proxy, err := http.ProxyFromEnvironment(&http.Request{URL: address})
	if err != nil {
		return false, fmt.Errorf("select HTTP proxy: %w", err)
	}
	return proxy == nil, nil
}

// ValidateRoute rejects endpoints and proxies that cannot honor the selected version.
func ValidateRoute(httpVersion string, address *url.URL) error {
	if httpVersion == HTTP3 {
		if address.Scheme != "https" {
			return errHTTP3Scheme
		}
		direct, err := directHTTPS(address)
		if err != nil {
			return err
		}
		if !direct {
			return errHTTP3Proxy
		}
		return nil
	}
	if httpVersion != HTTP2 || address.Scheme != "http" {
		return nil
	}
	proxy, err := http.ProxyFromEnvironment(&http.Request{URL: address})
	if err != nil {
		return fmt.Errorf("select HTTP proxy: %w", err)
	}
	if proxy == nil {
		return nil
	}
	// A forward proxy would receive an HTTP/1.1 request even with h2c selected.
	if proxy.Scheme != "socks5" && proxy.Scheme != "socks5h" {
		return errHTTP2Proxy
	}
	return nil
}

func newHTTPTransport(options Options, configuredTLS *tls.Config, resolver netconn.Resolver) *http.Transport {
	tlsConfig := configuredTLS.Clone()
	dialer := &net.Dialer{Timeout: options.Timeout}
	transport := &http.Transport{
		DisableCompression:     options.DisableCompression,
		MaxResponseHeaderBytes: options.MaxResponseHeaderBytes,
		DialContext:            resolver.DialContext(dialer, options.Timeout),
		TLSClientConfig:        tlsConfig,
		TLSHandshakeTimeout:    options.Timeout,
	}
	switch options.tcpMode() {
	case HTTP11:
		transport.Protocols = new(http.Protocols)
		transport.Protocols.SetHTTP1(true)
	case HTTP2:
		transport.Protocols = new(http.Protocols)
		transport.Protocols.SetHTTP2(true)
		transport.Protocols.SetUnencryptedHTTP2(true)
		// A peer can omit ALPN entirely. Reject that handshake before net/http
		// can send a request over HTTP/1.1, even with --insecure-no-verify.
		verify := tlsConfig.VerifyConnection
		tlsConfig.VerifyConnection = func(state tls.ConnectionState) error {
			if state.NegotiatedProtocol != "h2" {
				return errHTTP2ALPN
			}
			if verify != nil {
				return verify(state)
			}
			return nil
		}
	default:
		transport.ForceAttemptHTTP2 = true
	}
	return transport
}
