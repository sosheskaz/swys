// Package http constructs HTTP request commands.
package http

import "errors"

var (
	// ErrInvalidFlags identifies invalid HTTP command options.
	ErrInvalidFlags = errors.New("invalid HTTP options")
	errHTTP2ALPN    = errors.New("HTTP/2 required but the server did not negotiate h2 via ALPN")
	errHTTP2Proxy   = errors.New("cleartext HTTP/2 cannot use a forward proxy; use NO_PROXY for a direct connection")
	errHTTP3Scheme  = errors.New("HTTP/3 requires HTTPS")
	errHTTP3Proxy   = errors.New("HTTP/3 cannot use a proxy; use NO_PROXY for a direct connection")
	errHTTPStatus   = errors.New("HTTP response status indicates failure")
	errHTTPRedirect = errors.New("HTTP redirect could not be followed")
)
