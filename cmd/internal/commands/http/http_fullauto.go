package http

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
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"golang.org/x/net/http/httpguts"

	"github.com/sosheskaz/swys/internal/dnsquery"
	"github.com/sosheskaz/swys/internal/netconn"
)

// One command follows redirects serially. Each direct HTTPS origin owns a
// separate pool so a redirect cannot consume another origin's winning dial.
type fullAutoTransport struct {
	fallback           *netconn.HTTPTransport
	options            *httpOptions
	prepared           *httpPreparedRequest
	direct             map[string]*negotiatedRoute
	disableCompression bool
}

type negotiatedRoute struct {
	http.RoundTripper
	close func() error
}

// Close releases the origin pools and their UDP sockets after the last response.
func (t *fullAutoTransport) Close() error {
	t.fallback.CloseIdleConnections()
	var err error
	for _, route := range t.direct {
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
	if req.URL.Scheme != "https" || reservedHTTP3Method(req.Method) || req.Header.Get("Upgrade") != "" {
		return t.fallback, nil
	}
	proxy, err := http.ProxyFromEnvironment(req)
	if err != nil {
		return nil, fmt.Errorf("select HTTP proxy: %w", err)
	}
	if proxy != nil {
		return t.fallback, nil
	}

	host, port, err := httpsOrigin(req.URL)
	if err != nil {
		return nil, err
	}
	address := net.JoinHostPort(host, strconv.Itoa(int(port)))
	if route := t.direct[address]; route != nil {
		return route, nil
	}

	ctx := req.Context()
	if t.options.timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, t.options.timeout)
		defer cancel()
	}
	resolver, hint, err := resolveFullAuto(ctx, host, port, t.prepared.resolver, dnsquery.DefaultDependencies())
	if err != nil {
		return nil, err
	}
	config := t.prepared.tlsConfig.Clone()
	if config.ServerName == "" {
		config.ServerName = host
	}
	route, err := raceHandshakes(ctx, hint, func(ctx context.Context) (*negotiatedRoute, error) {
		return t.quicRoute(ctx, address, config.Clone(), resolver)
	}, func(ctx context.Context) (*negotiatedRoute, error) {
		return t.tcpRoute(ctx, address, config.Clone(), resolver)
	})
	traceHTTP3Hint(ctx, hint)
	if err != nil {
		return nil, err
	}
	t.direct[address] = route
	return route, nil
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
		return "", 0, fmt.Errorf("%w: invalid HTTPS port %q", ErrInvalidFlags, u.Port())
	}
	return host, uint16(port), nil
}

func resolveFullAuto(ctx context.Context, host string, port uint16, overrides httpResolver, deps dnsquery.Dependencies) (httpResolver, bool, error) {
	if _, _, ok := overrides.Lookup(net.JoinHostPort(host, strconv.Itoa(int(port)))); ok {
		return overrides, false, nil
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return nil, false, nil
	}

	// Only use the hint if it's already available when addresses are ready.
	// Keep single-label and local names out of direct DNS queries.
	name := strings.TrimSuffix(host, ".")
	hints := make(chan bool, 1)
	if strings.Contains(name, ".") && !strings.HasSuffix(name, ".localhost") && !strings.HasSuffix(name, ".local") {
		query, cancel := context.WithCancel(ctx)
		defer cancel()
		go func() {
			h3, err := dnsquery.AdvertisesHTTP3(query, host, port, deps)
			hints <- err == nil && h3
		}()
	}
	ips, err := deps.System.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, false, fmt.Errorf("resolve HTTPS host: %w", err)
	}
	var hint bool
	select {
	case hint = <-hints:
	default:
	}
	return netconn.ResolvedHost(host, port, ips), hint, nil
}

type routeDial func(context.Context) (*negotiatedRoute, error)

func raceHandshakes(ctx context.Context, preferQUIC bool, dialQUIC, dialTCP routeDial) (*negotiatedRoute, error) {
	race, cancel := context.WithCancel(ctx)
	defer cancel()
	type result struct {
		route *negotiatedRoute
		err   error
	}
	results := make(chan result, 2)
	start := func(dial routeDial) {
		go func() {
			route, err := dial(race)
			results <- result{route, err}
		}()
	}
	start(dialQUIC)
	pending := 1
	var timer <-chan time.Time
	if preferQUIC {
		delay := 100 * time.Millisecond
		if deadline, ok := ctx.Deadline(); ok {
			delay = min(delay, time.Until(deadline)/2)
		}
		timer = time.After(delay)
	} else {
		start(dialTCP)
		pending++
	}

	var winner *negotiatedRoute
	var failures error
	for pending > 0 {
		select {
		case <-timer:
			timer = nil
			start(dialTCP)
			pending++
		case r := <-results:
			pending--
			switch {
			case r.err != nil:
				failures = errors.Join(failures, r.err)
				if timer != nil && race.Err() == nil {
					timer = nil
					start(dialTCP)
					pending++
				}
			case winner == nil:
				winner = r.route
				cancel()
			default:
				// Both handshakes can succeed before cancellation propagates.
				_ = r.route.close() //nolint:errcheck // Unused connection cleanup cannot invalidate the winner.
			}
		}
	}
	if err := context.Cause(ctx); err != nil {
		if winner != nil {
			return nil, errors.Join(err, winner.close())
		}
		return nil, errors.Join(err, failures)
	}
	if winner == nil {
		return nil, fmt.Errorf("negotiate HTTPS: %w", failures)
	}
	return winner, nil
}

func (t *fullAutoTransport) quicRoute(ctx context.Context, address string, config *tls.Config, resolver httpResolver) (*negotiatedRoute, error) {
	config.NextProtos = []string{http3.NextProtoH3}
	route, err := openHTTP3Route(ctx, config, resolver, t.options.timeout, t.disableCompression)
	if err != nil {
		return nil, err
	}
	// Match http3.Transport's defaults for the preconnected session.
	conn, err := route.client.Dial(ctx, address, config, &quic.Config{
		MaxIncomingStreams: -1, KeepAlivePeriod: 10 * time.Second,
	})
	if err != nil {
		return nil, errors.Join(err, route.Close())
	}
	route.ready.Store(conn)
	return &negotiatedRoute{RoundTripper: route, close: route.Close}, nil
}

func (t *fullAutoTransport) tcpRoute(ctx context.Context, address string, config *tls.Config, resolver httpResolver) (*negotiatedRoute, error) {
	transport := newHTTPTransport(t.options, config, resolver)
	transport.DisableCompression = t.disableCompression
	// Clone initializes net/http's supported ALPNs, including builds and
	// runtime settings that disable HTTP/2. Only offer protocols it can use.
	config = transport.Clone().TLSClientConfig
	dial := func(ctx context.Context, network, addr string) (*tls.Conn, error) {
		raw, err := transport.DialContext(ctx, network, addr)
		if err != nil {
			return nil, fmt.Errorf("connect TCP: %w", err)
		}
		conn := tls.Client(raw, config)
		start := time.Now()
		if err := conn.HandshakeContext(ctx); err != nil {
			return nil, errors.Join(fmt.Errorf("TCP TLS handshake: %w", err), raw.Close())
		}
		traceTCPHandshake(ctx, start, time.Now())
		return conn, nil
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
		if t.options.timeout > 0 {
			var cancel context.CancelFunc
			ctx, cancel = context.WithTimeout(ctx, t.options.timeout)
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
