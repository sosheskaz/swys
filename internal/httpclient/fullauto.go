package httpclient

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"golang.org/x/net/http/httpguts"

	"github.com/sosheskaz/swys/internal/netconn"
)

// Each direct HTTPS origin owns its own pool. No network I/O runs under mu.
type fullAutoTransport struct {
	fallback *netconn.HTTPTransport
	direct   map[string]*negotiatedRoute
	options  Options
	mu       sync.Mutex
}

type negotiatedRoute struct {
	http.RoundTripper
	close func() error
}

// Close releases the origin pools and their UDP sockets after the last response.
func (t *fullAutoTransport) Close() error {
	t.mu.Lock()
	routes := t.direct
	t.direct = nil // A negotiation still in flight must discard its result.
	t.mu.Unlock()

	t.fallback.CloseIdleConnections()
	var err error
	for _, route := range routes {
		err = errors.Join(err, route.close())
	}
	return err
}

// RoundTrip selects a route before handing it the request body.
func (t *fullAutoTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	route, err := t.route(req)
	if err != nil {
		if req.Body != nil {
			err = errors.Join(err, req.Body.Close())
		}
		return nil, err
	}
	// This is the commit point. A request error must never trigger a second
	// attempt on the other protocol, even for a replayable body.
	return route.RoundTrip(req) //nolint:wrapcheck // Preserve transport errors.
}

func (t *fullAutoTransport) route(req *http.Request) (http.RoundTripper, error) {
	t.mu.Lock()
	closed := t.direct == nil
	t.mu.Unlock()
	if closed {
		return nil, net.ErrClosed
	}
	direct, err := fullAutoDirectHTTPS(req)
	if err != nil {
		return nil, err
	}
	if !direct {
		return t.fallback, nil
	}

	host, port, err := httpsOrigin(req.URL)
	if err != nil {
		return nil, err
	}
	address := net.JoinHostPort(host, strconv.Itoa(int(port)))
	t.mu.Lock()
	existing := t.direct[address]
	t.mu.Unlock()
	if existing != nil {
		return existing, nil
	}

	ctx := req.Context()
	if t.options.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, t.options.Timeout)
		defer cancel()
	}
	targets, hint, err := resolveFullAuto(ctx, host, port, t.options.Resolver, t.options.Hint, net.DefaultResolver.LookupNetIP)
	if err != nil {
		return nil, err
	}
	config := t.options.TLSConfig.Clone()
	if config.ServerName == "" {
		config.ServerName = host
	}
	route, err := raceHandshakes(ctx, hint == hintHTTP3, func(ctx context.Context) (*negotiatedRoute, error) {
		return t.quicRoute(ctx, address, config.Clone(), targets)
	}, func(ctx context.Context) (*negotiatedRoute, error) {
		return t.tcpRoute(ctx, address, config.Clone(), targets)
	})
	traceHTTP3Hint(ctx, hint)
	if err != nil {
		return nil, err
	}
	return t.installRoute(address, route)
}

func fullAutoDirectHTTPS(req *http.Request) (bool, error) {
	if ReservedHTTP3Method(req.Method) || req.Header.Get("Upgrade") != "" {
		return false, nil
	}
	return directHTTPS(req.URL)
}

func (t *fullAutoTransport) installRoute(address string, route *negotiatedRoute) (http.RoundTripper, error) {
	t.mu.Lock()
	existing := t.direct[address]
	if existing == nil && t.direct != nil {
		t.direct[address] = route
		t.mu.Unlock()
		return route, nil
	}
	t.mu.Unlock()

	// Another request or Close won the race. Release the unused route outside the lock.
	_ = route.close() //nolint:errcheck // Cleanup cannot invalidate the winner.
	if existing == nil {
		return nil, net.ErrClosed
	}
	return existing, nil
}

func httpsOrigin(u *url.URL) (string, uint16, error) {
	host := u.Hostname()
	if ip, err := netip.ParseAddr(host); err == nil {
		host = ip.String()
	} else {
		ascii, err := httpguts.PunycodeHostPort(host)
		if err != nil {
			return "", 0, fmt.Errorf("invalid HTTPS hostname: %w", err)
		}
		host = strings.ToLower(ascii)
	}
	if u.Port() == "" {
		return host, 443, nil
	}
	port, err := strconv.ParseUint(u.Port(), 10, 16)
	if err != nil || port == 0 {
		return "", 0, fmt.Errorf("%w: invalid HTTPS port %q", errInvalidOptions, u.Port())
	}
	return host, uint16(port), nil
}

type http3Hint string

const (
	hintDisabled http3Hint = "disabled"
	hintSkipped  http3Hint = "skipped"
	hintLate     http3Hint = "late"
	hintFailed   http3Hint = "query failed"
	hintNone     http3Hint = "no matching h3"
	hintHTTP3    http3Hint = "h3 (QUIC head start)"
)

func resolveFullAuto(ctx context.Context, host string, port uint16, overrides netconn.Resolver,
	lookupHint HintLookup, lookupIP func(context.Context, string, string) ([]netip.Addr, error),
) ([]netip.AddrPort, http3Hint, error) {
	hint := hintDisabled
	if lookupHint != nil {
		hint = hintSkipped
	}
	if _, _, ok := overrides.Lookup(net.JoinHostPort(host, strconv.Itoa(int(port)))); ok {
		return nil, hint, nil
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return nil, hint, nil
	}

	name := strings.TrimSuffix(host, ".")
	var hints <-chan http3Hint
	if lookupHint != nil && strings.Contains(name, ".") && !strings.HasSuffix(name, ".localhost") && !strings.HasSuffix(name, ".local") {
		var cancel context.CancelFunc
		hints, cancel = lookupHTTP3Hint(ctx, host, port, lookupHint)
		defer cancel()
	}
	ips, err := lookupIP(httpLookupContext(ctx), "ip", host)
	if err != nil {
		return nil, "", fmt.Errorf("resolve HTTPS host: %w", err)
	}
	// Never wait for an optional record once addresses are ready.
	if hints != nil {
		select {
		case hint = <-hints:
		default:
			hint = hintLate
		}
	}
	return netconn.Targets(ips, port), hint, nil
}

func lookupHTTP3Hint(ctx context.Context, host string, port uint16, lookupHint HintLookup) (<-chan http3Hint, context.CancelFunc) {
	// Keep the advisory query out of both origin attempts and address lookup timing.
	query, cancel := context.WithCancel(ctx)
	result := make(chan http3Hint, 1)
	go func() {
		h3, err := lookupHint(dnsLookupContext{query}, host, port) //nolint:contextcheck // The wrapper preserves cancellation and deadlines.
		switch {
		case err != nil:
			result <- hintFailed
		case h3:
			result <- hintHTTP3
		default:
			result <- hintNone
		}
	}()
	return result, cancel
}

type routeDial func(context.Context) (*negotiatedRoute, error)

func raceHandshakes(ctx context.Context, preferQUIC bool, dialQUIC, dialTCP routeDial) (*negotiatedRoute, error) {
	var delay time.Duration
	if preferQUIC {
		delay = 100 * time.Millisecond
	}
	route, err := netconn.RaceDials(ctx, delay, dialQUIC, dialTCP, func(r *negotiatedRoute) error { return r.close() })
	if err != nil {
		return nil, fmt.Errorf("negotiate HTTPS: %w", err)
	}
	if observer := observerFromContext(ctx); observer != nil {
		observer.Store(nil)
	}
	return route, nil
}

func (t *fullAutoTransport) quicRoute(ctx context.Context, address string, config *tls.Config, targets []netip.AddrPort) (*negotiatedRoute, error) {
	config.NextProtos = []string{http3.NextProtoH3}
	route, err := openHTTP3Route(ctx, config, t.options.Resolver, t.options)
	if err != nil {
		return nil, err
	}
	route.targets = targets
	// Match http3.Transport's defaults for the preconnected session.
	conn, err := route.client.Dial(ctx, address, config, &quic.Config{
		Versions:           []quic.Version{quic.SupportedVersions()[0]},
		MaxIncomingStreams: -1,
		KeepAlivePeriod:    10 * time.Second,
	})
	if err != nil {
		return nil, errors.Join(err, route.Close())
	}
	route.ready.Store(conn)
	return &negotiatedRoute{RoundTripper: route, close: route.Close}, nil
}

func (t *fullAutoTransport) tcpRoute(ctx context.Context, address string, config *tls.Config, targets []netip.AddrPort) (*negotiatedRoute, error) {
	resolver := t.options.Resolver
	if len(targets) > 0 {
		// A DNS result must not match an unrelated literal-IP override.
		resolver = nil
	}
	transport := newHTTPTransport(t.options, config, resolver)

	// Clone initializes net/http's supported ALPNs, including builds and
	// runtime settings that disable HTTP/2. Only offer protocols it can use.
	config = transport.Clone().TLSClientConfig
	dialOne := func(ctx context.Context, network, addr string) (*tls.Conn, error) {
		raw, err := transport.DialContext(ctx, network, addr)
		if err != nil {
			return nil, fmt.Errorf("connect TCP: %w", err)
		}
		conn := tls.Client(raw, config)
		start := time.Now()
		err = conn.HandshakeContext(ctx)
		traceHandshake(ctx, "tcp", raw.RemoteAddr().String(), start, err)
		if err != nil {
			return nil, errors.Join(fmt.Errorf("TCP TLS handshake: %w", err), raw.Close())
		}
		return conn, nil
	}
	dial := func(ctx context.Context, network, addr string) (*tls.Conn, error) {
		if len(targets) == 0 {
			return dialOne(ctx, network, addr)
		}
		return netconn.DialFamilies(ctx, targets, func(ctx context.Context, target netip.AddrPort) (*tls.Conn, error) {
			return dialOne(ctx, network, target.String())
		}, (*tls.Conn).Close)
	}
	conn, err := dial(ctx, "tcp", address)
	if err != nil {
		return nil, err
	}
	route := &negotiatedRoute{RoundTripper: transport}
	var ready atomic.Pointer[tls.Conn]
	ready.Store(conn)
	transport.DialTLSContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if first := ready.Swap(nil); first != nil {
			return first, nil
		}
		// A server may close a pooled connection between redirects.
		if t.options.Timeout > 0 {
			var cancel context.CancelFunc
			ctx, cancel = context.WithTimeout(ctx, t.options.Timeout)
			defer cancel()
		}
		next, err := dial(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		return next, nil
	}
	route.close = func() error {
		transport.CloseIdleConnections()
		if unused := ready.Swap(nil); unused != nil {
			return unused.Close()
		}
		return nil
	}
	return route, nil
}
