package http

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"

	"github.com/spf13/cobra"

	"github.com/sosheskaz/swys/internal/asym"
	"github.com/sosheskaz/swys/internal/netconn"
)

type httpRoundTripperFunc func(*http.Request) (*http.Response, error)

// RoundTrip implements http.RoundTripper for a function.
func (function httpRoundTripperFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	return function(request)
}

func executeHTTPRequest(cmd *cobra.Command, options *httpOptions, prepared *httpPreparedRequest) error {
	if prepared == nil || prepared.request == nil || prepared.body == nil {
		return fmt.Errorf("%w: request was not prepared", ErrInvalidFlags)
	}

	request := prepared.request
	defer prepared.cancel()
	routes, closeRoutes, err := newHTTPRoutes(options, prepared)
	if err != nil {
		return errors.Join(err, prepared.body.Close())
	}
	stopBodyClose := closeHTTPBodyOnCancellation(request.Context(), prepared.body)
	roundTripper, trace := httpTracingTransport(routes, prepared.tlsConfig, options.trace)

	response, requestErr := doHTTPWithRedirects(request, roundTripper, options)
	pendingErr := httpPendingError(options, response, requestErr)
	renderErr := writeHTTPResponse(cmd, options, request, response, pendingErr, trace)
	var responseCloseErr error
	if response != nil && response.Body != nil {
		responseCloseErr = response.Body.Close()
	}
	stopCloseErr := stopBodyClose()
	return errors.Join(renderErr, responseCloseErr, stopCloseErr, prepared.body.Close(), closeRoutes())
}

func closeHTTPBodyOnCancellation(ctx context.Context, body io.Closer) func() error {
	if body == nil {
		return func() error { return nil }
	}
	done := make(chan error, 1)
	stop := context.AfterFunc(ctx, func() {
		done <- body.Close()
	})
	return func() error {
		if !stop() {
			return <-done
		}
		return nil
	}
}

func newHTTPRoutes(options *httpOptions, prepared *httpPreparedRequest) (http.RoundTripper, func() error, error) {
	// An explicitly empty field opts out, while transports otherwise treat it as absent.
	disableCompression := len(prepared.request.Header.Values("Accept-Encoding")) != 0
	if options.httpVersion == httpVersion3 {
		return newHTTP3Routes(prepared, options.timeout, disableCompression)
	}
	transport := newHTTPTransport(options, prepared.tlsConfig, prepared.resolver)
	transport.DisableCompression = disableCompression
	routes := netconn.WithEnvironmentProxy(transport)
	if options.httpVersion == httpVersionFullAuto {
		full := &fullAutoTransport{
			fallback: routes, options: options, prepared: prepared, disableCompression: disableCompression,
			direct: make(map[string]*negotiatedRoute),
		}
		return full, full.Close, nil
	}
	return routes, func() error {
		routes.CloseIdleConnections()
		return nil
	}, nil
}

func newHTTPTransport(options *httpOptions, configuredTLS *tls.Config, resolver httpResolver) *http.Transport {
	tlsConfig := configuredTLS
	if tlsConfig == nil {
		tlsConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	} else {
		tlsConfig = tlsConfig.Clone()
	}
	dialer := &net.Dialer{Timeout: options.timeout}
	transport := &http.Transport{
		DialContext:         resolver.DialContext(dialer, options.timeout),
		TLSClientConfig:     tlsConfig,
		TLSHandshakeTimeout: options.timeout,
	}
	switch options.httpVersion {
	case httpVersion11:
		transport.Protocols = new(http.Protocols)
		transport.Protocols.SetHTTP1(true)
	case httpVersion2:
		transport.Protocols = new(http.Protocols)
		transport.Protocols.SetHTTP2(true)
		transport.Protocols.SetUnencryptedHTTP2(true)
		// A peer can omit ALPN entirely. Reject that handshake before net/http
		// can send a request over HTTP/1.1, even with --insecure-no-verify.
		tlsConfig.VerifyConnection = func(state tls.ConnectionState) error {
			if state.NegotiatedProtocol != "h2" {
				return errHTTP2ALPN
			}
			return nil
		}
	default:
		transport.ForceAttemptHTTP2 = true
	}
	return transport
}

func httpTracingTransport(transport http.RoundTripper, originTLS *tls.Config, enabled bool) (http.RoundTripper, *httpTrace) {
	if !enabled {
		return transport, nil
	}
	trace := newHTTPTrace()
	trace.tlsConfig = originTLS
	return httpRoundTripperFunc(func(request *http.Request) (*http.Response, error) {
		return trace.roundTrip(request, transport)
	}), trace
}

func doHTTPWithRedirects(request *http.Request, transport http.RoundTripper, options *httpOptions) (*http.Response, error) {
	getBody := request.GetBody
	checkRedirect, redirectError := httpRedirectChecker(options, getBody != nil)
	client := &http.Client{Transport: transport, CheckRedirect: checkRedirect}

	if request.Body != nil && request.Body != http.NoBody {
		// net/http consults the initial GetBody even after a hop drops the body,
		// and calls it before CheckRedirect. Plan hops without opening a source.
		request = request.WithContext(request.Context())
		request.GetBody = func() (io.ReadCloser, error) { return &httpPendingReplay{http.NoBody}, nil }
		client.Transport = httpReplayTransport(transport, getBody)
	}
	response, err := client.Do(request)
	return response, errors.Join(redirectError(), err)
}

// httpPendingReplay stays empty until the redirect passes policy. The client
// and transport can then both close the same upload, including on early responses.
type httpPendingReplay struct{ io.ReadCloser }

func httpReplayTransport(transport http.RoundTripper, getBody func() (io.ReadCloser, error)) http.RoundTripper {
	return httpRoundTripperFunc(func(hop *http.Request) (*http.Response, error) {
		if hop.GetBody == nil { // net/http dropped the body on an earlier hop.
			return transport.RoundTrip(hop)
		}
		wire := hop.WithContext(hop.Context())
		// Transport retries must see the source's actual replay capability.
		wire.GetBody = getBody
		if pending, ok := wire.Body.(*httpPendingReplay); ok {
			body, err := getBody()
			if err != nil {
				return nil, fmt.Errorf("replay HTTP request body: %w", err)
			}
			pending.ReadCloser = body
		}
		return transport.RoundTrip(wire)
	})
}

func httpRedirectChecker(options *httpOptions, replayable bool) (func(*http.Request, []*http.Request) error, func() error) {
	var redirectErr error
	var leftTLS bool
	checker := func(request *http.Request, via []*http.Request) error {
		if !options.follow {
			return http.ErrUseLastResponse
		}
		if len(via) > options.maxRedirects {
			redirectErr = fmt.Errorf("%w: maximum of %d redirects exceeded", errHTTPRedirect, options.maxRedirects)
			return http.ErrUseLastResponse
		}
		if err := validateHTTPRoute(options.httpVersion, request.URL); err != nil {
			redirectErr = fmt.Errorf("%w: %w", errHTTPRedirect, err)
			return http.ErrUseLastResponse
		}
		if request.GetBody != nil && !replayable {
			redirectErr = fmt.Errorf("%w: %s response requires replaying a non-replayable request body",
				errHTTPRedirect, asym.EscapeDiagnosticValue(request.Response.Status))
			return http.ErrUseLastResponse
		}
		// Go copies initial headers onto subsequent hops and can synthesize
		// Authorization from URL userinfo after CheckRedirect returns.
		leftTLS = leftTLS || via[len(via)-1].URL.Scheme == httpsScheme && request.URL.Scheme != httpsScheme
		if leftTLS {
			request.Header.Del("Authorization")
			request.URL.User = nil
		}
		return nil
	}
	return checker, func() error { return redirectErr }
}

func httpPendingError(options *httpOptions, response *http.Response, pendingErr error) error {
	if response != nil && options.fail && response.StatusCode >= http.StatusBadRequest && response.StatusCode <= 599 {
		pendingErr = errors.Join(pendingErr, fmt.Errorf("%w: %s", errHTTPStatus, asym.EscapeDiagnosticValue(response.Status)))
	}
	return pendingErr
}
