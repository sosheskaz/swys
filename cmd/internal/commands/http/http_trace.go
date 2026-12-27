package http

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptrace"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/sosheskaz/swys/cmd/internal/cli/tlsconfig"
	"github.com/sosheskaz/swys/internal/asym"
	"github.com/sosheskaz/swys/internal/httpclient"
	"github.com/sosheskaz/swys/internal/textdisplay"
)

type httpTrace struct {
	// tlsConfig lets diagnostics repeat verification that --insecure* tolerated.
	tlsConfig *tls.Config
	hops      []*httpTraceHop
	mu        sync.Mutex
}

type httpTraceHop struct { //nolint:govet // Grouping timestamps makes callback updates and timing derivation auditable.
	tls                                   *httpTraceTLS
	selectedConnect                       *httpTraceConnectAttempt
	connectAttempts                       []*httpTraceConnectAttempt
	method, url, address, network, reused string
	http3Hint                             string
	start, dnsStart, dnsDone, tlsStart    time.Time
	tlsDone, firstByte, end               time.Time
}

type httpTraceConnectAttempt struct {
	start, end        time.Time
	tlsStart, tlsDone time.Time
	network, address  string
	err               string
}

type httpTraceTLS struct { //nolint:govet // Grouping TLS labels keeps snapshot construction readable.
	certificates                       []*asym.CertInfo
	version, cipher, alpn, verifyError string
	verified                           *bool
}

type httpTraceView struct { //nolint:govet // Field order keeps timing JSON in its documented reading order.
	Method     string                 `json:"method"`
	URL        string                 `json:"url"`
	Address    string                 `json:"address,omitempty"`
	Network    string                 `json:"network,omitempty"`
	Connection string                 `json:"connection,omitempty"`
	HTTP3Hint  string                 `json:"http3_hint,omitempty"`
	DNS        string                 `json:"dns,omitempty"`
	Connect    string                 `json:"connect,omitempty"`
	Attempts   []httpTraceConnectView `json:"connect_attempts,omitempty"`
	TLS        *httpTraceTLSView      `json:"tls,omitempty"`
	FirstByte  string                 `json:"first_byte,omitempty"`
	Transfer   string                 `json:"transfer,omitempty"`
	Total      string                 `json:"total,omitempty"`
}

type httpTraceConnectView struct {
	Network  string `json:"network"`
	Address  string `json:"address"`
	Duration string `json:"duration,omitempty"`
	Error    string `json:"error,omitempty"`
	Selected bool   `json:"selected"`
}

type httpTraceTLSView struct {
	Version      string            `json:"version,omitempty"`
	Cipher       string            `json:"cipher,omitempty"`
	ALPN         string            `json:"alpn,omitempty"`
	Verified     *bool             `json:"verified,omitempty"`
	VerifyError  string            `json:"verification_error,omitempty"`
	Handshake    string            `json:"handshake,omitempty"`
	Certificates []json.RawMessage `json:"certificates,omitempty"`
	incomplete   bool
}

func newHTTPTrace() *httpTrace { return &httpTrace{} }

func (trace *httpTrace) hooks(hop *httpTraceHop) httpclient.Hooks {
	return httpclient.Hooks{
		Hint: func(hint string) {
			trace.mu.Lock()
			defer trace.mu.Unlock()
			hop.http3Hint = hint
		},
		// A sibling dial may finish later, and net/http traces an already
		// completed handshake at handoff. Keep each interval on its own attempt.
		Handshake: func(network, address string, start time.Time, err error) {
			trace.mu.Lock()
			defer trace.mu.Unlock()
			if attempt := connectAttemptForAddress(hop.connectAttempts, network, address); attempt != nil {
				attempt.tlsStart, attempt.tlsDone = start, time.Now()
				if err != nil {
					attempt.err = err.Error()
				}
			}
		},
	}
}

func (trace *httpTrace) roundTrip(request *http.Request, transport http.RoundTripper) (*http.Response, error) {
	hop := &httpTraceHop{start: time.Now(), method: request.Method, url: request.URL.Redacted()}
	trace.mu.Lock()
	trace.finishLocked(hop.start)
	trace.hops = append(trace.hops, hop)
	trace.mu.Unlock()

	setTime := func(target *time.Time) { trace.mu.Lock(); *target = time.Now(); trace.mu.Unlock() }
	clientTrace := &httptrace.ClientTrace{
		DNSStart: func(httptrace.DNSStartInfo) { setTime(&hop.dnsStart) },
		DNSDone:  func(httptrace.DNSDoneInfo) { setTime(&hop.dnsDone) },
		ConnectStart: func(network, address string) {
			trace.mu.Lock()
			hop.connectAttempts = append(hop.connectAttempts, &httpTraceConnectAttempt{
				start: time.Now(), network: network, address: address,
			})
			trace.mu.Unlock()
		},
		ConnectDone: func(network, address string, connectErr error) {
			trace.mu.Lock()
			if attempt := unfinishedConnectAttempt(hop.connectAttempts, network, address); attempt != nil {
				attempt.end = time.Now()
				if connectErr != nil {
					attempt.err = connectErr.Error()
				}
			}
			trace.mu.Unlock()
		},
		TLSHandshakeStart: func() {
			trace.mu.Lock()
			defer trace.mu.Unlock()
			if hop.selectedConnect == nil {
				// A proxy handshake can precede the origin handshake on the same hop.
				hop.tlsStart, hop.tlsDone, hop.tls = time.Now(), time.Time{}, nil
			}
		},
		TLSHandshakeDone: func(state tls.ConnectionState, err error) {
			done := time.Now()
			if err != nil || !state.HandshakeComplete {
				trace.mu.Lock()
				if hop.tls == nil {
					hop.tlsDone = done
				}
				trace.mu.Unlock()
				return
			}
			detail := trace.tlsDetails(&state, request.URL.Hostname())
			trace.mu.Lock()
			hop.tlsDone, hop.tls = done, detail
			trace.mu.Unlock()
		},
		GotConn: func(info httptrace.GotConnInfo) {
			trace.mu.Lock()
			if info.Reused {
				hop.reused = "reused"
			} else {
				hop.reused = "new"
			}
			if info.Conn != nil {
				hop.address = info.Conn.RemoteAddr().String()
				hop.network = info.Conn.RemoteAddr().Network()
				hop.selectedConnect = connectAttemptForAddress(hop.connectAttempts, hop.network, hop.address)
				if hop.selectedConnect != nil {
					hop.network = hop.selectedConnect.network
					if !hop.selectedConnect.tlsStart.IsZero() {
						hop.tlsStart, hop.tlsDone = hop.selectedConnect.tlsStart, hop.selectedConnect.tlsDone
					}
				}
			}
			trace.mu.Unlock()
		},
		GotFirstResponseByte: func() { setTime(&hop.firstByte) },
	}
	ctx := httpclient.WithHooks(request.Context(), trace.hooks(hop))
	response, err := transport.RoundTrip(request.WithContext(httptrace.WithClientTrace(ctx, clientTrace)))
	if err != nil {
		trace.mu.Lock()
		hop.end = time.Now()
		trace.mu.Unlock()
	}
	if err != nil {
		return response, fmt.Errorf("perform traced HTTP round trip: %w", err)
	}
	return response, nil
}

func (trace *httpTrace) tlsDetails(state *tls.ConnectionState, host string) *httpTraceTLS {
	detail := &httpTraceTLS{
		version: tls.VersionName(state.Version), cipher: tls.CipherSuiteName(state.CipherSuite),
		alpn: state.NegotiatedProtocol,
	}
	if len(state.PeerCertificates) == 0 {
		return detail
	}
	chains, verifyErr := tlsconfig.VerifiedChains(state, trace.tlsConfig, host)
	detail.verified = new(len(chains) > 0)
	if verifyErr != nil {
		detail.verifyError = verifyErr.Error()
	}
	detail.certificates = make([]*asym.CertInfo, len(state.PeerCertificates))
	for i, certificate := range state.PeerCertificates {
		detail.certificates[i] = asym.NewCertInfo(certificate)
		detail.certificates[i].Verified = certificateInVerifiedChains(certificate, chains)
	}
	return detail
}

func unfinishedConnectAttempt(attempts []*httpTraceConnectAttempt, network, address string) *httpTraceConnectAttempt {
	for i := len(attempts) - 1; i >= 0; i-- {
		attempt := attempts[i]
		if attempt.network == network && attempt.address == address && attempt.end.IsZero() {
			return attempt
		}
	}
	return nil
}

func connectAttemptForAddress(attempts []*httpTraceConnectAttempt, network, address string) *httpTraceConnectAttempt {
	for i := len(attempts) - 1; i >= 0; i-- {
		if attempts[i].address == address && strings.TrimRight(attempts[i].network, "46") == strings.TrimRight(network, "46") {
			return attempts[i]
		}
	}
	return nil
}

// httpTraceVerified explains a verification failure that an --insecure* flag tolerated.
func httpTraceVerified(detail *httpTraceTLSView) string {
	if detail.Verified == nil {
		return ""
	}
	if detail.VerifyError == "" {
		return strconv.FormatBool(*detail.Verified)
	}
	return "false (" + detail.VerifyError + ")"
}

func certificateInVerifiedChains(certificate *x509.Certificate, chains [][]*x509.Certificate) bool {
	for _, chain := range chains {
		for _, verifiedCertificate := range chain {
			if bytes.Equal(certificate.Raw, verifiedCertificate.Raw) {
				return true
			}
		}
	}
	return false
}

func (trace *httpTrace) finish() {
	if trace == nil {
		return
	}
	trace.mu.Lock()
	defer trace.mu.Unlock()
	trace.finishLocked(time.Now())
}

func (trace *httpTrace) finishLocked(now time.Time) {
	if len(trace.hops) != 0 && trace.hops[len(trace.hops)-1].end.IsZero() {
		trace.hops[len(trace.hops)-1].end = now
	}
}

func (trace *httpTrace) views() []httpTraceView {
	if trace == nil {
		return nil
	}
	trace.mu.Lock()
	defer trace.mu.Unlock()
	views := make([]httpTraceView, 0, len(trace.hops))
	for _, hop := range trace.hops {
		view := httpTraceView{Method: hop.method, URL: hop.url, Address: hop.address, Network: hop.network, Connection: hop.reused, HTTP3Hint: hop.http3Hint}
		view.DNS = elapsed(hop.dnsStart, firstNonZero(hop.dnsDone, firstConnectStart(hop.connectAttempts), hop.tlsStart, hop.firstByte, hop.end))
		selected := hop.selectedConnect
		if selected == nil {
			selected = firstCompletedConnectAttempt(hop.connectAttempts)
		}
		if selected != nil {
			view.Connect = elapsed(selected.start, firstNonZero(selected.end, hop.tlsStart, hop.firstByte, hop.end))
		}
		view.Attempts = connectAttemptViews(hop.connectAttempts, hop.selectedConnect)
		view.FirstByte = elapsed(hop.start, hop.firstByte)
		view.Transfer = elapsed(hop.firstByte, hop.end)
		view.Total = elapsed(hop.start, hop.end)
		if hop.tls != nil {
			certificates := make([]json.RawMessage, 0, len(hop.tls.certificates))
			for _, certificate := range hop.tls.certificates {
				var output bytes.Buffer
				if err := (&asym.JSONFormatter{}).Format(certificate, &output); err == nil {
					certificates = append(certificates, bytes.TrimSpace(output.Bytes()))
				}
			}
			view.TLS = &httpTraceTLSView{
				Version: hop.tls.version, Cipher: hop.tls.cipher, ALPN: hop.tls.alpn,
				Verified: hop.tls.verified, VerifyError: hop.tls.verifyError,
				Handshake:    elapsed(hop.tlsStart, firstNonZero(hop.tlsDone, hop.firstByte, hop.end)),
				Certificates: certificates,
			}
		} else {
			start, done := hop.tlsStart, firstNonZero(hop.tlsDone, hop.end)
			if selected != nil && !selected.tlsDone.IsZero() {
				start, done = selected.tlsStart, selected.tlsDone
			}
			if duration := elapsed(start, done); duration != "" {
				view.TLS = &httpTraceTLSView{Handshake: duration, incomplete: true}
			}
		}
		views = append(views, view)
	}
	return views
}

func firstConnectStart(attempts []*httpTraceConnectAttempt) time.Time {
	if len(attempts) == 0 {
		return time.Time{}
	}
	return attempts[0].start
}

func firstCompletedConnectAttempt(attempts []*httpTraceConnectAttempt) *httpTraceConnectAttempt {
	for _, attempt := range attempts {
		if !attempt.end.IsZero() {
			return attempt
		}
	}
	return nil
}

func connectAttemptViews(attempts []*httpTraceConnectAttempt, selected *httpTraceConnectAttempt) []httpTraceConnectView {
	views := make([]httpTraceConnectView, 0, len(attempts))
	for _, attempt := range attempts {
		views = append(views, httpTraceConnectView{
			Network: attempt.network, Address: attempt.address, Duration: elapsed(attempt.start, attempt.end),
			Error: attempt.err, Selected: attempt == selected,
		})
	}
	return views
}

func elapsed(start, end time.Time) string {
	if start.IsZero() || end.IsZero() || end.Before(start) {
		return ""
	}
	return end.Sub(start).Round(time.Microsecond).String()
}

func firstNonZero(values ...time.Time) time.Time {
	for _, value := range values {
		if !value.IsZero() {
			return value
		}
	}
	return time.Time{}
}

func (trace *httpTrace) writeText(output io.Writer, options textdisplay.Options) error {
	printer := textdisplay.New(output, options)
	section := func(title string, fields []textdisplay.Field) {
		available := fields[:0]
		for _, field := range fields {
			if field.Value != "" {
				available = append(available, field)
			}
		}
		if len(available) > 0 {
			printer.Section(title)
			printer.Fields(available)
		}
	}
	views := trace.views()
	for index := range views {
		view := &views[index]
		if index > 0 {
			printer.Blank()
		}
		printer.Heading(fmt.Sprintf("http trace %d: %s %s", index+1, view.Method, view.URL))
		connection := []textdisplay.Field{
			{Label: "network", Value: view.Network},
			{Label: "address", Value: view.Address},
			{Label: "connection", Value: view.Connection},
			{Label: "http3 hint", Value: view.HTTP3Hint},
		}
		for _, attempt := range view.Attempts {
			value := fmt.Sprintf("%s %s, duration=%s", attempt.Network, attempt.Address, attempt.Duration)
			if attempt.Error != "" {
				value += ", error=" + attempt.Error
			}
			if attempt.Selected {
				value += ", selected"
			}
			connection = append(connection, textdisplay.Field{Label: "attempt", Value: value})
		}
		section("Connection", connection)
		section("Timing", []textdisplay.Field{
			{Label: "dns", Value: view.DNS},
			{Label: "connect", Value: view.Connect},
			{Label: "first byte", Value: view.FirstByte},
			{Label: "transfer", Value: view.Transfer},
			{Label: "total", Value: view.Total},
		})
		if detail := view.TLS; detail != nil {
			handshake := detail.Handshake
			if detail.incomplete {
				handshake = "not completed after " + handshake
			}
			fields := []textdisplay.Field{
				{Label: "version", Value: detail.Version},
				{Label: "cipher", Value: detail.Cipher},
				{Label: "alpn", Value: detail.ALPN},
				{Label: "verified", Value: httpTraceVerified(detail)},
				{Label: "handshake", Value: handshake},
			}
			for _, certificate := range detail.Certificates {
				fields = append(fields, textdisplay.Field{Label: "certificate", Value: string(certificate)})
			}
			section("TLS", fields)
		}
	}
	return printer.Err()
}
