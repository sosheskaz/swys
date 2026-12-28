// Package dnsquery resolves DNS queries through system, plaintext, TLS, QUIC, and HTTPS transports.
package dnsquery

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	externalDNS "codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
	"golang.org/x/net/dns/dnsmessage"

	"github.com/sosheskaz/swys/internal/httpclient"
	"github.com/sosheskaz/swys/internal/netconn"
)

// Resolver identifies the source used to resolve a query.
type Resolver string

// Transport identifies a direct DNS transport.
type Transport string

// Resolver and transport values accepted by Request.
const (
	ResolverSystem      Resolver  = "system"
	ResolverDirect      Resolver  = "dns"
	TransportUDP        Transport = "udp"
	TransportTCP        Transport = "tcp"
	TransportTLS        Transport = "tls"
	TransportQUIC       Transport = "quic"
	TransportHTTPS      Transport = "https"
	dnsMessageMediaType           = "application/dns-message"
)

var (
	// ErrInvalidRequest indicates an internally inconsistent request.
	ErrInvalidRequest = errors.New("invalid DNS request")
	// ErrInvalidEndpoint indicates an invalid direct resolver endpoint.
	ErrInvalidEndpoint = errors.New("invalid DNS endpoint")
	// ErrResponseMismatch indicates a response that does not match its query.
	ErrResponseMismatch = errors.New("DNS response does not match query")
	// ErrNoConfiguredServer indicates that the host has no configured DNS server.
	ErrNoConfiguredServer = errors.New("no configured DNS servers found")
	// ErrResolverUnavailable indicates a missing resolver dependency.
	ErrResolverUnavailable = errors.New("DNS resolver is unavailable")
	errDoHStatus           = errors.New("unexpected DoH status")
	errDoHContentType      = errors.New("invalid DoH content type")
	errDoHResponseTooLarge = errors.New("DoH response too large")
)

// Endpoint is a validated direct resolver endpoint.
type Endpoint struct {
	Transport       Transport
	address         string
	dohURL          *url.URL
	parsedTransport Transport
}

// Address returns the endpoint's normalized host and port.
func (e Endpoint) Address() string { return e.address }

// CanUseQUIC reports whether this resolver can use DoQ or HTTP/3.
func (e Endpoint) CanUseQUIC(httpMode string) bool {
	if e.dohURL == nil {
		return e.Transport == TransportQUIC
	}
	u := e.httpsURL()
	return httpclient.CanUseQUIC(httpMode, &http.Request{URL: &u, Method: http.MethodPost})
}

func (e Endpoint) httpsURL() url.URL {
	u := *e.dohURL
	u.Host = e.address
	return u
}

// Request describes one DNS lookup.
type Request struct { //nolint:govet // Field order follows request semantics and the public contract.
	Resolver              Resolver
	Endpoint              *Endpoint
	ConfiguredPort        *uint16
	DefaultPort           uint16 // Fallback for configured UDP servers that omit a port. Zero means 53.
	Lookup                string
	Name                  string
	Type                  uint16
	TLSConfig             *tls.Config
	QUICInitialPacketSize int // Initial UDP payload bytes for DoQ and HTTP/3.
	HTTP3DNSHint          bool
	HTTPMode              string // Only for DNS over HTTPS. Empty uses automatic TCP negotiation.
}

// SystemResolver is the subset of net.Resolver used for system lookups.
type SystemResolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
	LookupAddr(ctx context.Context, addr string) ([]string, error)
}

// PlaintextExchange exchanges a DNS message over UDP or TCP.
// Multiple explicit servers can invoke it concurrently.
// Received wire messages retain their original bytes in Msg.Data, behind the
// library's two-octet length, for question validation.
type PlaintextExchange func(context.Context, *externalDNS.Msg, Transport, string) (*externalDNS.Msg, error)

// Dependencies supplies host and network integrations.
type Dependencies struct {
	System            SystemResolver
	ConfiguredServers func() ([]string, error)
	PlaintextExchange PlaintextExchange
}

// Answer is one normalized DNS answer.
type Answer struct {
	Name  string  `json:"name"`
	Type  string  `json:"type"`
	Class string  `json:"class"`
	TTL   *uint32 `json:"ttl"`
	Value string  `json:"value"`
}

// Result is the resolver-independent representation rendered by the command.
type Result struct {
	Resolver           Resolver   `json:"resolver"`
	Server             *string    `json:"server"`
	Transport          *Transport `json:"transport"`
	HTTPVersion        string     `json:"http_version,omitempty"`
	QueryName          string     `json:"query_name"`
	QueryType          string     `json:"query_type"`
	Status             *string    `json:"status"`
	ID                 *uint16    `json:"id"`
	Authoritative      *bool      `json:"authoritative"`
	Truncated          *bool      `json:"truncated"`
	RecursionAvailable *bool      `json:"recursion_available"`
	Answers            []Answer   `json:"answers"`
}

// DefaultDependencies returns the production resolver integrations.
func DefaultDependencies() Dependencies {
	return Dependencies{System: net.DefaultResolver, ConfiguredServers: configuredDNSServers, PlaintextExchange: exchangePlaintext}
}

// UsesPlaintextDefaultPort reports whether an endpoint needs its UDP or TCP
// fallback port. Encrypted DNS has its own transport-specific defaults.
func UsesPlaintextDefaultPort(raw string) bool {
	transport, host, _, err := parseEndpointURL(raw)
	if err != nil || (transport != TransportUDP && transport != TransportTCP) {
		return false
	}
	_, _, err = net.SplitHostPort(host)
	return err != nil
}

// ParseEndpoint validates and normalizes a direct resolver endpoint.
func ParseEndpoint(raw string, explicitPort *uint16) (Endpoint, error) {
	return ParseEndpointWithDefaultPort(raw, explicitPort, 0)
}

// ParseEndpointWithDefaultPort sets the fallback for UDP and TCP endpoints.
// Unlike an explicit port, a default never conflicts with an inline port.
func ParseEndpointWithDefaultPort(raw string, explicitPort *uint16, defaultPort uint16) (Endpoint, error) {
	if raw == "" || explicitPort != nil && *explicitPort == 0 {
		return Endpoint{}, fmt.Errorf("%w: empty endpoint or zero port", ErrInvalidEndpoint)
	}
	transport, host, parsed, err := parseEndpointURL(raw)
	if err != nil {
		return Endpoint{}, err
	}
	if defaultPort == 0 {
		defaultPort = 53
	}
	if transport == TransportTLS || transport == TransportQUIC {
		defaultPort = 853
	}
	if transport == TransportHTTPS {
		defaultPort = 443
	}
	address, err := normalizeAddress(host, defaultPort, explicitPort)
	if err != nil {
		return Endpoint{}, err
	}
	// RFC 9250 §4.1.1 forbids DoQ on the conventional plaintext DNS port.
	if transport == TransportQUIC && strings.HasSuffix(address, ":53") {
		return Endpoint{}, fmt.Errorf("%w: DNS over QUIC cannot use port 53", ErrInvalidEndpoint)
	}
	if transport != TransportHTTPS {
		parsed = nil
	}
	return Endpoint{Transport: transport, address: address, dohURL: parsed, parsedTransport: transport}, nil
}

func parseEndpointURL(raw string) (Transport, string, *url.URL, error) {
	if !strings.Contains(raw, "://") {
		if strings.ContainsAny(raw, "/?#@") {
			return "", "", nil, ErrInvalidEndpoint
		}
		return TransportUDP, raw, nil, nil
	}
	if strings.Contains(raw, "#") {
		return "", "", nil, fmt.Errorf("%w: fragments are not allowed", ErrInvalidEndpoint)
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", "", nil, fmt.Errorf("%w: %w", ErrInvalidEndpoint, err)
	}
	transport := Transport(u.Scheme)
	if !validTransport(transport) {
		return "", "", nil, fmt.Errorf("%w: unsupported scheme", ErrInvalidEndpoint)
	}
	if err := validateEndpointURL(u, transport); err != nil {
		return "", "", nil, err
	}
	if transport == TransportHTTPS && u.Path == "" {
		u.Path = "/dns-query"
	}
	return transport, u.Host, u, nil
}

func validTransport(transport Transport) bool {
	return transport == TransportUDP || transport == TransportTCP || transport.Encrypted()
}

// Encrypted reports whether the transport uses a TLS identity and trust policy.
func (transport Transport) Encrypted() bool {
	return transport == TransportTLS || transport == TransportHTTPS || transport == TransportQUIC
}

func validateEndpointURL(endpoint *url.URL, transport Transport) error {
	if endpoint.Hostname() == "" || endpoint.User != nil || endpoint.Fragment != "" {
		return ErrInvalidEndpoint
	}
	if transport != TransportHTTPS && (endpoint.Path != "" || endpoint.RawQuery != "" || endpoint.ForceQuery) {
		return ErrInvalidEndpoint
	}
	return nil
}

func normalizeAddress(raw string, defaultPort uint16, explicit *uint16) (string, error) {
	if host, portText, err := net.SplitHostPort(raw); err == nil {
		if host == "" {
			return "", ErrInvalidEndpoint
		}
		if _, hostErr := endpointHost(host); hostErr != nil {
			return "", hostErr
		}
		port, e := strconv.ParseUint(portText, 10, 16)
		if e != nil || port == 0 {
			return "", ErrInvalidEndpoint
		}
		if explicit != nil && port != uint64(*explicit) {
			return "", ErrInvalidEndpoint
		}
		return net.JoinHostPort(host, strconv.FormatUint(port, 10)), nil
	}
	host, err := endpointHost(raw)
	if err != nil {
		return "", err
	}
	port := defaultPort
	if explicit != nil {
		port = *explicit
	}
	return net.JoinHostPort(host, strconv.Itoa(int(port))), nil
}

func endpointHost(raw string) (string, error) {
	if raw == "" {
		return "", ErrInvalidEndpoint
	}
	if !strings.ContainsAny(raw, "[]") {
		if !strings.Contains(raw, ":") {
			return raw, nil
		}
		address, err := netip.ParseAddr(raw)
		if err != nil || !address.Is6() {
			return "", ErrInvalidEndpoint
		}
		return raw, nil
	}
	if strings.Count(raw, "[") != 1 || strings.Count(raw, "]") != 1 || !strings.HasPrefix(raw, "[") || !strings.HasSuffix(raw, "]") {
		return "", ErrInvalidEndpoint
	}
	host := strings.TrimSuffix(strings.TrimPrefix(raw, "["), "]")
	if host == "" {
		return "", ErrInvalidEndpoint
	}
	if strings.Contains(host, ":") {
		address, err := netip.ParseAddr(host)
		if err != nil || !address.Is6() {
			return "", ErrInvalidEndpoint
		}
	}
	return host, nil
}

// Resolve executes a validated DNS request.
//
//nolint:gocritic // Value input keeps ownership explicit at the package boundary.
func Resolve(ctx context.Context, request Request, deps Dependencies) (Result, error) {
	if err := validateRequest(&request); err != nil {
		return Result{}, err
	}
	if request.Resolver == ResolverSystem {
		return resolveSystem(ctx, &request, deps.System)
	}
	reply, err := queryDirect(ctx, &request, deps)
	if err != nil {
		return Result{}, err
	}
	return makeResult(&request, &reply), nil
}

func validateRequest(r *Request) error {
	if r.Lookup == "" || r.Name == "" || r.Type == 0 {
		return ErrInvalidRequest
	}
	if r.HTTPMode != "" {
		if r.Endpoint == nil || r.Endpoint.Transport != TransportHTTPS {
			return ErrInvalidRequest
		}
		if err := httpclient.ValidateMode(r.HTTPMode); err != nil {
			return fmt.Errorf("%w: %w", ErrInvalidRequest, err)
		}
	}
	if r.Resolver == ResolverSystem {
		return validateSystemRequest(r)
	}
	if r.Resolver != ResolverDirect {
		return ErrInvalidRequest
	}
	return validateDirectRequest(r)
}

func validateSystemRequest(r *Request) error {
	if r.Endpoint != nil || r.ConfiguredPort != nil || r.DefaultPort != 0 || r.TLSConfig != nil {
		return ErrInvalidRequest
	}
	return nil
}

func validateDirectRequest(r *Request) error {
	if r.Endpoint != nil && (r.ConfiguredPort != nil || r.DefaultPort != 0) {
		return ErrInvalidRequest
	}
	if r.ConfiguredPort != nil && *r.ConfiguredPort == 0 {
		return ErrInvalidRequest
	}
	if r.Endpoint != nil {
		if err := validateEndpoint(*r.Endpoint); err != nil {
			return err
		}
	}
	if r.Endpoint == nil || !r.Endpoint.Transport.Encrypted() {
		if r.TLSConfig != nil {
			return ErrInvalidRequest
		}
	} else if r.TLSConfig == nil {
		return ErrInvalidRequest
	}
	return nil
}

func validateEndpoint(endpoint Endpoint) error {
	if !validTransport(endpoint.Transport) || endpoint.Transport != endpoint.parsedTransport || endpoint.address == "" {
		return ErrInvalidEndpoint
	}
	if endpoint.Transport == TransportHTTPS {
		if endpoint.dohURL == nil {
			return ErrInvalidEndpoint
		}
	} else if endpoint.dohURL != nil {
		return ErrInvalidEndpoint
	}
	host, port, err := net.SplitHostPort(endpoint.address)
	if err != nil || host == "" {
		return ErrInvalidEndpoint
	}
	parsedPort, err := strconv.ParseUint(port, 10, 16)
	if err != nil || parsedPort == 0 {
		return ErrInvalidEndpoint
	}
	return nil
}

func resolveSystem(ctx context.Context, r *Request, res SystemResolver) (Result, error) {
	if res == nil {
		return Result{}, fmt.Errorf("%w: system", ErrResolverUnavailable)
	}
	typeName := externalDNS.TypeToString[r.Type]
	result := Result{Resolver: ResolverSystem, QueryName: dnsutil.Fqdn(r.Name), QueryType: typeName, Answers: []Answer{}}
	switch r.Type {
	case externalDNS.TypeA, externalDNS.TypeAAAA:
		network := "ip4"
		if r.Type == externalDNS.TypeAAAA {
			network = "ip6"
		}
		addrs, err := res.LookupNetIP(ctx, network, r.Lookup)
		if err != nil {
			return Result{}, fmt.Errorf("system address lookup: %w", err)
		}
		for _, a := range addrs {
			result.Answers = append(result.Answers, Answer{Name: dnsutil.Fqdn(r.Lookup), Type: typeName, Class: "IN", Value: a.String()})
		}
	case externalDNS.TypePTR:
		names, err := res.LookupAddr(ctx, r.Lookup)
		if err != nil {
			return Result{}, fmt.Errorf("system reverse lookup: %w", err)
		}
		for _, n := range names {
			result.Answers = append(result.Answers, Answer{Name: r.Name, Type: typeName, Class: "IN", Value: dnsutil.Fqdn(n)})
		}
	default:
		return Result{}, ErrInvalidRequest
	}
	return result, nil
}

type directReply struct {
	message     *externalDNS.Msg
	server      string
	transport   Transport
	httpVersion string
}

func queryDirect(ctx context.Context, r *Request, deps Dependencies) (directReply, error) {
	candidates, err := requestEndpoints(r, deps)
	if err != nil {
		return directReply{}, err
	}
	request := externalDNS.NewMsg(r.Name, r.Type)
	if request == nil {
		return directReply{}, ErrInvalidRequest
	}
	if r.Endpoint != nil && r.Endpoint.Transport == TransportQUIC {
		// The QUIC stream identifies the transaction (RFC 9250 §4.2.1).
		request.ID = 0
	}
	var errs []error
	for i, candidate := range candidates {
		if candidate.err != nil {
			errs = append(errs, candidate.err)
			continue
		}
		e := candidate.endpoint
		attempt, cancel := attemptContext(ctx, len(candidates)-i)
		reply, err := exchange(attempt, request.Copy(), e, r, deps)
		cancel()
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if err = validateResponse(request, reply.message); err != nil {
			errs = append(errs, err)
			continue
		}
		return reply, nil
	}
	return directReply{}, fmt.Errorf("DNS query failed: %w", errors.Join(errs...))
}

type endpointCandidate struct {
	err      error
	endpoint Endpoint
}

func requestEndpoints(r *Request, deps Dependencies) ([]endpointCandidate, error) {
	if r.Endpoint != nil {
		return []endpointCandidate{{endpoint: *r.Endpoint}}, nil
	}
	if deps.ConfiguredServers == nil {
		return nil, ErrResolverUnavailable
	}
	servers, err := deps.ConfiguredServers()
	if err != nil {
		return nil, fmt.Errorf("read configured DNS servers: %w", err)
	}
	if len(servers) == 0 {
		return nil, ErrNoConfiguredServer
	}
	candidates := make([]endpointCandidate, 0, len(servers))
	for _, server := range servers {
		endpoint, parseErr := ParseEndpointWithDefaultPort(server, r.ConfiguredPort, r.DefaultPort)
		if parseErr == nil && endpoint.Transport != TransportUDP {
			parseErr = fmt.Errorf("%w: configured DNS servers require UDP", ErrInvalidEndpoint)
		}
		candidates = append(candidates, endpointCandidate{endpoint: endpoint, err: parseErr})
	}
	return candidates, nil
}

// Only configured nameservers with a remaining fallback need a shorter deadline.
func attemptContext(parent context.Context, remaining int) (context.Context, context.CancelFunc) {
	deadline, ok := parent.Deadline()
	if !ok || remaining <= 1 {
		return context.WithCancel(parent)
	}
	return context.WithTimeout(parent, time.Until(deadline)/time.Duration(remaining))
}

func exchange(ctx context.Context, q *externalDNS.Msg, e Endpoint, r *Request, deps Dependencies) (directReply, error) {
	reply := directReply{server: e.address, transport: e.Transport}
	var err error
	switch e.Transport {
	case TransportTLS:
		reply.message, err = exchangeTLS(ctx, q, e, r.TLSConfig)
	case TransportQUIC:
		reply.message, err = exchangeQUIC(ctx, q, e, r)
	case TransportHTTPS:
		reply.message, reply.httpVersion, err = exchangeHTTPS(ctx, q, e, r, deps)
	case TransportUDP, TransportTCP:
		if deps.PlaintextExchange == nil {
			return directReply{}, ErrResolverUnavailable
		}
		reply.message, err = deps.PlaintextExchange(ctx, q, e.Transport, e.address)
		if err == nil && e.Transport == TransportUDP && reply.message != nil && reply.message.Truncated {
			if validationErr := validateResponse(q, reply.message); validationErr != nil {
				return directReply{}, validationErr
			}
			reply.transport = TransportTCP
			reply.message, err = deps.PlaintextExchange(ctx, q, TransportTCP, e.address)
		}
	default:
		return directReply{}, ErrInvalidRequest
	}
	return reply, err
}

func validateResponse(q, r *externalDNS.Msg) error {
	if r == nil || !r.Response || r.ID != q.ID || r.Opcode != q.Opcode || len(q.Question) != 1 || len(r.Question) != 1 {
		return ErrResponseMismatch
	}
	a, b := q.Question[0], r.Question[0]
	if externalDNS.RRToType(a) != externalDNS.RRToType(b) || a.Header().Class != b.Header().Class ||
		!matchesQuestionName(a.Header().Name, b.Header().Name, r.Data) {

		return ErrResponseMismatch
	}
	return nil
}

func matchesQuestionName(query, reply string, data []byte) bool {
	if !dnsutil.IsFqdn(reply) || !externalDNS.EqualName(query, reply) {
		return false
	}
	if data == nil {
		return true
	}
	wire, ok := dataWire(data)
	if !ok {
		return false
	}
	// Our query encoder uses every dot as a label separator. dnsmessage rejects a
	// dot inside a wire label, which the record decoder flattens into the same text.
	var parser dnsmessage.Parser
	if _, err := parser.Start(wire); err != nil {
		return false
	}
	question, err := parser.Question()
	return err == nil && question.Name.String() == reply
}

// Since v0.6.154, codeberg.org/miekg/dns keeps an RFC 1035 §4.2.2 two-octet
// length in front of the message in Msg.Data. The wire helpers isolate this layout
// from callers that need bare messages.

// packWire packs m and returns its bare message, which aliases m.Data.
func packWire(m *externalDNS.Msg, what string) ([]byte, error) {
	if err := m.Pack(); err != nil {
		return nil, fmt.Errorf("pack %s: %w", what, err)
	}
	wire, ok := dataWire(m.Data)
	if !ok {
		return nil, fmt.Errorf("pack %s: %w: inconsistent length prefix", what, ErrInvalidRequest)
	}
	return wire, nil
}

// unpackWire decodes a bare message received from a transport.
func unpackWire(wire []byte, what string) (*externalDNS.Msg, error) {
	if len(wire) > externalDNS.MaxMsgSize {
		return nil, ErrResponseMismatch
	}
	data := make([]byte, externalDNS.MsgPrefixSize+len(wire))
	binary.BigEndian.PutUint16(data, uint16(len(wire))) //nolint:gosec // Length is bounded by DNS MaxMsgSize.
	copy(data[externalDNS.MsgPrefixSize:], wire)
	m := &externalDNS.Msg{Data: data}
	if err := m.Unpack(); err != nil {
		return nil, fmt.Errorf("unpack %s: %w", what, err)
	}
	return m, nil
}

// dataWire returns the bare message in a Msg.Data value, rejecting data whose
// prefix disagrees with its length so a future layout change fails closed.
func dataWire(data []byte) ([]byte, bool) {
	if len(data) < externalDNS.MsgPrefixSize {
		return nil, false
	}
	wire := data[externalDNS.MsgPrefixSize:]
	return wire, int(binary.BigEndian.Uint16(data)) == len(wire)
}

func makeResult(q *Request, reply *directReply) Result {
	r := reply.message
	status := externalDNS.RcodeToString[r.Rcode]
	if status == "" {
		status = strconv.Itoa(int(r.Rcode))
	}
	result := Result{
		Resolver: ResolverDirect, Server: &reply.server, Transport: &reply.transport, HTTPVersion: reply.httpVersion,
		QueryName: dnsutil.Fqdn(q.Name), QueryType: externalDNS.TypeToString[q.Type],
		Status: &status, ID: &r.ID, Authoritative: &r.Authoritative,
		Truncated: &r.Truncated, RecursionAvailable: &r.RecursionAvailable,
		Answers: make([]Answer, 0, len(r.Answer)),
	}
	for _, rr := range r.Answer {
		ttl := rr.Header().TTL
		typ := externalDNS.TypeToString[externalDNS.RRToType(rr)]
		if typ == "" {
			typ = "TYPE" + strconv.Itoa(int(externalDNS.RRToType(rr)))
		}
		class := externalDNS.ClassToString[rr.Header().Class]
		if class == "" {
			class = strconv.FormatUint(uint64(rr.Header().Class), 10)
		}
		value := ""
		if d := rr.Data(); d != nil {
			value = d.String()
		}
		result.Answers = append(result.Answers, Answer{Name: rr.Header().Name, Type: typ, Class: class, TTL: &ttl, Value: value})
	}
	return result
}

func tlsConfig(e Endpoint, in *tls.Config) (*tls.Config, error) {
	c := in.Clone()
	if c.ServerName == "" {
		host, _, err := net.SplitHostPort(e.address)
		if err != nil {
			return nil, fmt.Errorf("split DNS endpoint: %w", err)
		}
		c.ServerName = host
	}
	return c, nil
}

func exchangeTLS(ctx context.Context, q *externalDNS.Msg, e Endpoint, c *tls.Config) (_ *externalDNS.Msg, retErr error) {
	config, err := tlsConfig(e, c)
	if err != nil {
		return nil, err
	}
	conn, err := netconn.DialTLS(ctx, e.address, config)
	if err != nil {
		return nil, err
	}
	defer func() { retErr = errors.Join(retErr, conn.Close()) }()
	stopWatching, err := watchDNSConnectionContext(ctx, conn)
	if err != nil {
		return nil, err
	}
	defer stopWatching()
	frame, err := packDNSFrame(q, "TLS")
	if err != nil {
		return nil, err
	}
	if _, err = conn.Write(frame); err != nil {
		return nil, contextError(ctx, err)
	}
	var l [2]byte
	if _, err = io.ReadFull(conn, l[:]); err != nil {
		return nil, contextError(ctx, err)
	}
	wire := make([]byte, int(binary.BigEndian.Uint16(l[:])))
	if _, err = io.ReadFull(conn, wire); err != nil {
		return nil, contextError(ctx, err)
	}
	m, err := unpackWire(wire, "DNS-over-TLS response")
	if err != nil {
		return nil, err
	}
	return m, nil
}

func packDNSFrame(q *externalDNS.Msg, protocol string) ([]byte, error) {
	if _, err := packWire(q, "DNS-over-"+protocol+" query"); err != nil {
		return nil, err
	}
	// Both TLS and QUIC use the validated two-octet prefix already in Data.
	return q.Data, nil
}

func watchDNSConnectionContext(ctx context.Context, conn net.Conn) (func(), error) {
	// Install the configured deadline first so it cannot overwrite a cancellation deadline.
	if d, ok := ctx.Deadline(); ok {
		if err := conn.SetDeadline(d); err != nil {
			return nil, fmt.Errorf("set DNS-over-TLS deadline: %w", err)
		}
	}
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = conn.SetDeadline(time.Now()) //nolint:errcheck // Cancellation best-effort unblocks pending I/O.
		case <-done:
		}
	}()
	return func() { close(done) }, nil
}

func contextError(ctx context.Context, err error) error {
	if e := ctx.Err(); e != nil {
		return errors.Join(e, err)
	}
	var ne net.Error
	if d, ok := ctx.Deadline(); ok && !time.Now().Before(d) && errors.As(err, &ne) && ne.Timeout() {
		return errors.Join(context.DeadlineExceeded, err)
	}
	return err
}

func exchangeHTTPS(ctx context.Context, q *externalDNS.Msg, e Endpoint, request *Request, deps Dependencies) (_ *externalDNS.Msg, _ string, retErr error) {
	query, err := packWire(q, "DNS-over-HTTPS query")
	if err != nil {
		return nil, "", err
	}
	u := e.httpsURL()
	config, err := tlsConfig(e, request.TLSConfig)
	if err != nil {
		return nil, "", err
	}
	tr, err := httpclient.New(ctx, httpclient.Options{
		Mode: request.HTTPMode, TLSConfig: config, Hint: HTTP3Hint(request.HTTP3DNSHint, deps),
		QUICInitialPacketSize: request.QUICInitialPacketSize,
	})
	if err != nil {
		return nil, "", fmt.Errorf("configure DNS-over-HTTPS transport: %w", err)
	}
	defer func() { retErr = errors.Join(retErr, tr.Close()) }()
	client := &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(query))
	if err != nil {
		return nil, "", fmt.Errorf("create DNS-over-HTTPS request: %w", err)
	}
	req.Header.Set("Content-Type", dnsMessageMediaType)
	req.Header.Set("Accept", dnsMessageMediaType)
	resp, err := client.Do(req)
	if err != nil {
		return nil, "", fmt.Errorf("send DNS-over-HTTPS request: %w", err)
	}
	defer func() { retErr = errors.Join(retErr, resp.Body.Close()) }()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, "", fmt.Errorf("%w: HTTP %d", errDoHStatus, resp.StatusCode)
	}
	mt, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if err != nil || mt != dnsMessageMediaType {
		return nil, "", errDoHContentType
	}
	wire, err := io.ReadAll(io.LimitReader(resp.Body, externalDNS.MaxMsgSize+1))
	if err != nil {
		return nil, "", fmt.Errorf("read DNS-over-HTTPS response: %w", err)
	}
	if len(wire) > externalDNS.MaxMsgSize {
		return nil, "", errDoHResponseTooLarge
	}
	m, err := unpackWire(wire, "DNS-over-HTTPS response")
	if err != nil {
		return nil, "", err
	}
	if age := dohResponseAge(resp.Header.Values("Age")); age > 0 {
		for _, answer := range m.Answer {
			header := answer.Header()
			header.TTL -= min(header.TTL, age)
		}
	}
	return m, dohHTTPVersion(resp.TLS.NegotiatedProtocol), nil
}

func dohHTTPVersion(alpn string) string {
	// HTTP/1.x servers control the status line, including its version.
	// Without ALPN our HTTPS transport uses HTTP/1.1.
	switch alpn {
	case "h3":
		return "HTTP/3.0"
	case "h2":
		return "HTTP/2.0"
	default:
		return "HTTP/1.1"
	}
}

// RFC 9111 §§1.2.2 and 5.1 use the first list member, ignore invalid ages,
// and saturate ages too large to represent. RFC 9110 §5.6.1.2 skips empty members.
func dohResponseAge(fields []string) uint32 {
	for _, field := range fields {
		for member := range strings.SplitSeq(field, ",") {
			value := strings.Trim(member, " \t")
			if value == "" {
				continue
			}
			if strings.TrimLeft(value, "0123456789") != "" {
				return 0
			}
			age, err := strconv.ParseUint(value, 10, 32)
			if err != nil {
				return math.MaxUint32
			}
			return uint32(age)
		}
	}
	return 0
}

func exchangePlaintext(ctx context.Context, q *externalDNS.Msg, t Transport, address string) (*externalDNS.Msg, error) {
	timeout := 100 * 365 * 24 * time.Hour
	if d, ok := ctx.Deadline(); ok {
		timeout = time.Until(d)
		if timeout <= 0 {
			return nil, context.DeadlineExceeded
		}
	}
	conn, err := (&net.Dialer{Timeout: timeout}).DialContext(ctx, string(t), address)
	if err != nil {
		return nil, fmt.Errorf("dial DNS server: %w", err)
	}
	return exchangePlaintextConn(ctx, q, conn, timeout)
}

func exchangePlaintextConn(ctx context.Context, q *externalDNS.Msg, conn net.Conn, timeout time.Duration) (*externalDNS.Msg, error) {
	// The DNS client installs its own deadlines, which could overwrite a
	// cancellation deadline. Closing this owned connection cannot be undone.
	closeConn := sync.OnceValue(conn.Close)
	stop := context.AfterFunc(ctx, func() {
		_ = closeConn() //nolint:errcheck // The close result is joined below.
	})
	client := externalDNS.NewClient()
	client.ReadTimeout = timeout
	client.WriteTimeout = timeout
	r, _, xerr := client.ExchangeWithConn(ctx, q, conn)
	stop()
	err := errors.Join(xerr, closeConn())
	if err != nil {
		if ce := ctx.Err(); ce != nil {
			return nil, errors.Join(ce, err)
		}
		return nil, err
	}
	return r, nil
}
