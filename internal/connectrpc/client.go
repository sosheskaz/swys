package connectrpc

import (
	"context"
	"crypto/tls"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"strings"
	"time"

	"connectrpc.com/connect/v2"
	"connectrpc.com/connect/v2/connecthttp"

	"github.com/sosheskaz/swys/internal/httpclient"
	"github.com/sosheskaz/swys/internal/netconn"
	"github.com/sosheskaz/swys/internal/quicclient"
)

// Options bounds individual messages and connection establishment independently.
type Options struct {
	TLS                   *tls.Config
	Resolves              netconn.Resolver
	Hint                  httpclient.HintLookup
	HTTPMode              string
	ConnectTimeout        time.Duration
	Wait                  time.Duration
	MaxMessageSize        int
	QUICInitialPacketSize uint16
	RequireDuplex         bool
}

// Client owns the HTTP connection pool for one command invocation.
type Client struct {
	client    *connect.Client
	transport *httpclient.Transport
	endpoint  Endpoint
}

// NewClient creates one application transport independent of reflection.
func NewClient(ctx context.Context, endpoint Endpoint, options Options) (*Client, error) {
	httpClient, transport, err := newHTTPClient(ctx, endpoint, options)
	if err != nil {
		return nil, err
	}
	baseURL := endpoint.URL.Scheme + "://" + endpoint.URL.Host
	connectTransport := connecthttp.NewTransport(httpClient, baseURL,
		connecthttp.WithCodecs(JSONCodec{MaxBytes: options.MaxMessageSize}),
		connecthttp.WithReadMaxBytes(wireReadLimit(options.MaxMessageSize)),
		connecthttp.WithSendMaxBytes(options.MaxMessageSize),
	)
	return &Client{client: connect.NewClient(connectTransport, responseWait(options.Wait)), transport: transport, endpoint: endpoint}, nil
}

func wireReadLimit(limit int) int {
	// Small gzip messages may be larger on the wire. The codec enforces the
	// exact JSON limit while Connect bounds framing and decompression buffers.
	overhead := limit/8 + 1024
	if limit > math.MaxInt-overhead {
		return math.MaxInt
	}
	return limit + overhead
}

func newHTTPClient(ctx context.Context, endpoint Endpoint, options Options) (*http.Client, *httpclient.Transport, error) {
	routes, err := httpclient.New(ctx, httpclient.Options{
		Mode: options.HTTPMode, Hint: options.Hint, RequireDuplex: options.RequireDuplex,
		TLSConfig: options.TLS, Resolver: options.Resolves,
		Timeout: options.ConnectTimeout, MaxResponseHeaderBytes: 1 << 20,
		QUICInitialPacketSize: int(options.QUICInitialPacketSize),
	})
	if err != nil {
		return nil, nil, fmt.Errorf("prepare Connect HTTP transport: %w", err)
	}
	client := &http.Client{
		Transport: &requestTransport{
			base: routes, endpoint: endpoint, setup: options.ConnectTimeout,
			requireHTTP2: options.RequireDuplex && (endpoint.URL.Scheme == "http" ||
				options.HTTPMode != httpclient.HTTP3 && options.HTTPMode != httpclient.FullAuto),
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return client, routes, nil
}

// Close releases the connection pool and any QUIC socket.
func (client *Client) Close() error { return client.transport.Close() }

// Unary invokes a procedure, preserving headers and transport details in ctx's CallInfo.
func (client *Client) Unary(ctx context.Context, request jsontext.Value) (jsontext.Value, error) {
	ctx, diagnose := httpclient.WithSetupDiagnostics(ctx)
	var response jsontext.Value
	if err := client.client.CallUnary(ctx, connect.Spec{Procedure: client.endpoint.Procedure}, &request, &response); err != nil {
		return nil, fmt.Errorf("invoke Connect method: %w", diagnose(err))
	}
	return response, nil
}

type requestTransport struct {
	base         http.RoundTripper
	endpoint     Endpoint
	setup        time.Duration
	requireHTTP2 bool
}

// RoundTrip bounds setup without imposing a deadline on an acquired connection.
func (transport *requestTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	ctx, cancel := context.WithCancelCause(request.Context())
	var timer *time.Timer
	if transport.setup > 0 {
		timer = time.AfterFunc(transport.setup, func() {
			cancel(fmt.Errorf("connection setup timed out after %s: %w", transport.setup, context.DeadlineExceeded))
		})
		defer timer.Stop()
		ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
			GotConn: func(httptrace.GotConnInfo) { timer.Stop() },
		})
	}
	request = request.Clone(ctx)
	// Connect-Go joins decoded paths. Retain escaped routing prefixes verbatim.
	urlCopy := *transport.endpoint.URL
	if transport.endpoint.Procedure == "" {
		// Reflection selects v1 or v1alpha dynamically under the same routing prefix.
		urlCopy.RawPath = strings.TrimRight(urlCopy.EscapedPath(), "/") + request.URL.EscapedPath()
		path, err := url.PathUnescape(urlCopy.RawPath)
		if err != nil {
			cancel(nil)
			return nil, fmt.Errorf("build reflection URL: %w", err)
		}
		urlCopy.Path = path
	}
	request.URL = &urlCopy
	response, err := transport.base.RoundTrip(request)
	if err != nil {
		operation := "perform Connect HTTP request"
		if transport.requireHTTP2 {
			operation += " (HTTP/2 required for this call)"
		}
		cause := context.Cause(ctx)
		cancel(nil)
		if _, observed := errors.AsType[*quicclient.HandshakeTimeoutError](err); cause != nil && !observed {
			return nil, fmt.Errorf("%s: %w", operation, cause)
		}
		return nil, fmt.Errorf("%s: %w", operation, err)
	}
	// A multiplexed server can reject a request before the upload ends.
	// WroteRequest may never succeed, but the error body still needs a bound.
	if response.ProtoMajor >= 2 && response.StatusCode > 299 {
		if startWait, ok := ctx.Value(responseWaitKey{}).(func()); ok {
			startWait()
		}
	}
	response.Body = &responseBody{ReadCloser: response.Body, cancel: cancel}
	return response, nil
}

type responseBody struct {
	io.ReadCloser
	cancel context.CancelCauseFunc
}

// Close releases both the response and its request context.
func (body *responseBody) Close() error {
	defer body.cancel(nil)
	if err := body.ReadCloser.Close(); err != nil {
		return fmt.Errorf("close Connect response: %w", err)
	}
	return nil
}
