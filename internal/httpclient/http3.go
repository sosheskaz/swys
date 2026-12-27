package httpclient

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"

	"github.com/sosheskaz/swys/internal/netconn"
	"github.com/sosheskaz/swys/internal/quicclient"
)

// ReservedHTTP3Method identifies methods quic-go would silently rewrite.
// It converts these custom methods to GET and HEAD.
func ReservedHTTP3Method(method string) bool {
	return method == http3.MethodGet0RTT || method == http3.MethodHead0RTT
}

type http3Route struct {
	client    *http3.Transport
	transport *quic.Transport
	ready     atomic.Pointer[quic.Conn]
	pending   map[string]*handshakes
	targets   []netip.AddrPort
	mu        sync.Mutex
}

func openHTTP3Route(ctx context.Context, tlsConfig *tls.Config, resolver netconn.Resolver, options Options) (*http3Route, error) {
	transport, err := quicclient.Open(ctx)
	if err != nil {
		return nil, err
	}
	route := &http3Route{transport: transport, pending: make(map[string]*handshakes)}
	route.client = &http3.Transport{
		TLSClientConfig:        tlsConfig,
		DisableCompression:     options.DisableCompression,
		MaxResponseHeaderBytes: int(options.MaxResponseHeaderBytes),
		Dial: func(ctx context.Context, address string, tlsConfig *tls.Config, config *quic.Config) (*quic.Conn, error) {
			if ready := route.ready.Swap(nil); ready != nil {
				return ready, nil
			}
			if timeout := options.Timeout; timeout > 0 {
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, timeout)
				defer cancel()
			}
			handshake, err := quicclient.HandshakeConfig(config, options.QUICInitialPacketSize)
			if err != nil {
				return nil, err
			}
			return route.dialHTTP3(ctx, resolver, address, tlsConfig, handshake)
		},
	}
	return route, nil
}

// RoundTrip preserves request cancellation errors while streaming the response.
func (r *http3Route) RoundTrip(request *http.Request) (*http.Response, error) {
	// quic-go shares a dial across requests and detaches its cancellation.
	// Use its own pool key and stop observing as soon as it hands off a session.
	observer := observerFromContext(request.Context())
	var address string
	var setup *handshakes
	release := func() {
		if setup != nil {
			r.release(address)
			setup = nil
		}
	}
	defer release()
	trace := &httptrace.ClientTrace{
		GetConn: func(origin string) {
			release()
			address = origin
			setup = r.track(address, observer)
		},
		GotConn: func(httptrace.GotConnInfo) { release() },
	}
	ctx := httptrace.WithClientTrace(request.Context(), trace)
	response, err := r.client.RoundTrip(request.WithContext(ctx))
	if err != nil {
		if setup != nil {
			if detail := setup.timeout(trace, err); detail != nil {
				err = detail
			}
		}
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

func (r *http3Route) dialHTTP3(ctx context.Context, resolver netconn.Resolver, address string,
	tlsConfig *tls.Config, config *quic.Config,
) (*quic.Conn, error) {
	targets, override, err := quicclient.Resolve(httpLookupContext(ctx), address, resolver, r.targets)
	if err != nil {
		return nil, err
	}
	setup := r.track(address, observerFromContext(ctx))
	defer r.release(address)
	dial := func(ctx context.Context, target netip.AddrPort) (*quic.Conn, error) {
		return r.dialQUIC(ctx, setup, target, tlsConfig, config)
	}
	var conn *quic.Conn
	if override {
		conn, err = netconn.DialSeries(ctx, targets, dial)
	} else {
		conn, err = netconn.DialFamilies(ctx, targets, dial, func(unused *quic.Conn) error {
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

func (r *http3Route) dialQUIC(ctx context.Context, setup *handshakes, target netip.AddrPort,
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
	attempt := &quicclient.Attempt{Start: time.Now(), Target: target}
	var once sync.Once
	h := &handshake{Attempt: attempt, trace: trace, finish: func(err error) {
		once.Do(func() {
			traceHandshake(ctx, "udp", target.String(), attempt.Start, err)
			if trace != nil && trace.ConnectDone != nil {
				trace.ConnectDone("udp", target.String(), err)
			}
		})
	}}
	setup.start(h)
	conn, err := r.transport.Dial(ctx, net.UDPAddrFromAddrPort(target), tlsConfig, attempt.Observe(config))
	err = attempt.Diagnose(err)
	h.finish(err)
	setup.done(h, err)
	if err != nil {
		return nil, quicclient.HandshakeError(err, config.InitialPacketSize)
	}
	return conn, nil
}
