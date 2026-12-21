package http

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"os"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

// quic-go would silently rewrite these custom methods to GET and HEAD.
func reservedHTTP3Method(method string) bool {
	return method == http3.MethodGet0RTT || method == http3.MethodHead0RTT
}

func newHTTP3Routes(prepared *httpPreparedRequest, timeout time.Duration, disableCompression bool) (http.RoundTripper, func() error, error) {
	route, err := openHTTP3Route(prepared.request.Context(), prepared.tlsConfig, prepared.resolver, timeout, disableCompression)
	if err != nil {
		return nil, nil, err
	}
	return route, route.Close, nil
}

type http3Route struct {
	client    *http3.Transport
	transport *quic.Transport
	ready     atomic.Pointer[quic.Conn]
	targets   []netip.AddrPort
}

func openHTTP3Route(ctx context.Context, tlsConfig *tls.Config, resolver httpResolver, timeout time.Duration, disableCompression bool) (*http3Route, error) {
	// quic-go logs UDP buffer tuning warnings to process stderr, bypassing
	// Cobra. Its only switch is process-wide, so preserve any explicit value.
	const warningSetting = "QUIC_GO_DISABLE_RECEIVE_BUFFER_WARNING"
	if _, set := os.LookupEnv(warningSetting); !set {
		if err := os.Setenv(warningSetting, "true"); err != nil {
			return nil, fmt.Errorf("configure QUIC buffer warnings: %w", err)
		}
	}
	socket, err := (&net.ListenConfig{}).ListenPacket(ctx, "udp", ":0")
	if err != nil {
		return nil, fmt.Errorf("open HTTP/3 socket: %w", err)
	}
	transport := &quic.Transport{Conn: socket}
	route := &http3Route{transport: transport}
	route.client = &http3.Transport{
		TLSClientConfig:    tlsConfig,
		DisableCompression: disableCompression,
		Dial: func(ctx context.Context, address string, tlsConfig *tls.Config, config *quic.Config) (*quic.Conn, error) {
			if ready := route.ready.Swap(nil); ready != nil {
				return ready, nil
			}
			if timeout > 0 {
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, timeout)
				defer cancel()

				// Preserve HTTP/3 defaults (including keep-alives) and avoid
				// mutating the config shared by concurrent dials. Let the setup
				// context expire first so callers receive DeadlineExceeded.
				config = config.Clone()
				config.HandshakeIdleTimeout = 2 * min(timeout, math.MaxInt64/4)
			}
			return route.dialHTTP3(ctx, resolver, address, tlsConfig, config)
		},
	}
	return route, nil
}

// RoundTrip preserves request cancellation errors while streaming the response.
func (r *http3Route) RoundTrip(request *http.Request) (*http.Response, error) {
	response, err := r.client.RoundTrip(request)
	if err != nil {
		return nil, fmt.Errorf("perform HTTP/3 request: %w", err)
	}
	response.Body = &http3ResponseBody{ReadCloser: response.Body, request: request}
	return response, nil
}

// Close pooled sessions and stop pending dials before releasing the socket.
func (r *http3Route) Close() error {
	err := r.client.Close()
	if unused := r.ready.Swap(nil); unused != nil {
		err = errors.Join(err, unused.CloseWithError(0, ""))
	}
	return errors.Join(err, r.transport.Close(), r.transport.Conn.Close())
}

type http3ResponseBody struct {
	io.ReadCloser
	request *http.Request
}

func (body *http3ResponseBody) Read(p []byte) (int, error) {
	n, err := body.ReadCloser.Read(p)
	// quic-go reports only the stream reset once headers have arrived.
	if err != nil && errors.Is(err, &http3.Error{ErrorCode: http3.ErrCodeRequestCanceled}) {
		return n, errors.Join(context.Cause(body.request.Context()), err)
	}
	return n, err //nolint:wrapcheck // Preserve EOF and unrelated stream errors.
}

func (r *http3Route) dialHTTP3(ctx context.Context, resolver httpResolver, address string,
	tlsConfig *tls.Config, config *quic.Config,
) (*quic.Conn, error) {
	targets := r.targets
	addresses, port, override := resolver.Lookup(address)
	if override {
		targets = httpTargets(addresses, port)
	} else if len(targets) == 0 {
		host, service, err := net.SplitHostPort(address)
		if err != nil {
			return nil, fmt.Errorf("split HTTP/3 address: %w", err)
		}
		number, err := strconv.ParseUint(service, 10, 16)
		if err != nil {
			return nil, fmt.Errorf("resolve HTTP/3 port: %w", err)
		}
		ips, err := net.DefaultResolver.LookupNetIP(httpLookupContext(ctx), "ip", host)
		if err != nil {
			return nil, fmt.Errorf("resolve HTTP/3 host: %w", err)
		}
		targets = httpTargets(ips, uint16(number))
	}

	dial := func(ctx context.Context, target netip.AddrPort) (*quic.Conn, error) {
		return dialQUIC(ctx, r.transport, net.UDPAddrFromAddrPort(target), tlsConfig, config)
	}
	var conn *quic.Conn
	var err error
	if override {
		conn, err = dialHTTPSeries(ctx, targets, dial)
	} else {
		conn, err = dialHTTPFamilies(ctx, targets, dial, func(unused *quic.Conn) error {
			return unused.CloseWithError(0, "")
		})
	}
	if err != nil {
		return nil, fmt.Errorf("connect HTTP/3 to %s: %w", address, err)
	}
	// Only the winner can supply TLS details. An aborted sibling may
	// complete after a successful handshake with an empty TLS state.
	if trace := httptrace.ContextClientTrace(ctx); trace != nil && trace.TLSHandshakeDone != nil {
		trace.TLSHandshakeDone(conn.ConnectionState().TLS, nil)
	}
	return conn, nil
}

func dialQUIC(ctx context.Context, transport *quic.Transport, target *net.UDPAddr,
	tlsConfig *tls.Config, config *quic.Config,
) (*quic.Conn, error) {
	// A custom Dial replaces the transport's connect and TLS tracing hooks.
	trace := httptrace.ContextClientTrace(ctx)
	if trace != nil && trace.ConnectStart != nil {
		trace.ConnectStart("udp", target.String())
	}
	if trace != nil && trace.TLSHandshakeStart != nil {
		trace.TLSHandshakeStart()
	}
	start := time.Now()
	conn, err := transport.Dial(ctx, target, tlsConfig, config)
	traceHandshake(ctx, "udp", target.String(), start, err)
	if trace != nil && trace.ConnectDone != nil {
		trace.ConnectDone("udp", target.String(), err)
	}
	if err != nil {
		return nil, fmt.Errorf("QUIC handshake: %w", err)
	}
	return conn, nil
}
