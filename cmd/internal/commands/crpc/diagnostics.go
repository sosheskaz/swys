package crpc

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"

	"connectrpc.com/connect/v2"
	"connectrpc.com/connect/v2/connecthttp"

	"github.com/sosheskaz/swys/cmd/internal/cli/tlsconfig"
	"github.com/sosheskaz/swys/internal/textdisplay"
)

type diagnosticError struct{ cause error }

func (err *diagnosticError) Error() string { return textdisplay.Escape(err.cause.Error()) }
func (err *diagnosticError) Unwrap() error { return err.cause }

func safeError(err error) error {
	if err == nil {
		return nil
	}
	return &diagnosticError{cause: err}
}

func writeDiagnostics(ctx context.Context, output io.Writer, operation string, call *connect.CallInfo, callErr error, config *tls.Config) error {
	var buffer strings.Builder
	status := "OK"
	if callErr != nil {
		status = textdisplay.Escape(callErr.Error())
	}
	fmt.Fprintf(&buffer, "%s status: %s\n", operation, status)
	if info, exists := connecthttp.ClientInfoForContext(ctx); exists {
		fmt.Fprintf(&buffer, "%s transport: %s", operation, textdisplay.Escape(info.ResponseProto()))
		if state := info.TLS(); state != nil {
			requestURL := info.RequestURL()
			fmt.Fprintf(&buffer, "; %s; cipher=%s; server name=%s; verified=%s",
				tls.VersionName(state.Version), tls.CipherSuiteName(state.CipherSuite),
				textdisplay.Escape(state.ServerName), verifiedDiagnostic(state, config, requestURL.Hostname()))
		}
		buffer.WriteByte('\n')
	}
	for _, section := range []struct {
		header *connect.Header
		name   string
	}{
		{call.ResponseHeader(), "header"}, {call.ResponseTrailer(), "trailer"},
	} {
		var names []string
		for name := range section.header.All() {
			names = append(names, name)
		}
		slices.Sort(names)
		for _, name := range names {
			for _, value := range section.header.Values(name) {
				fmt.Fprintf(&buffer, "%s %s: %s: %s\n", operation, section.name, textdisplay.Escape(name), textdisplay.Escape(value))
			}
		}
	}
	if _, err := io.WriteString(output, buffer.String()); err != nil {
		return fmt.Errorf("write Connect diagnostics: %w", err)
	}
	return nil
}

// verifiedDiagnostic explains a verification failure that an --insecure* flag tolerated.
func verifiedDiagnostic(state *tls.ConnectionState, config *tls.Config, host string) string {
	chains, err := tlsconfig.VerifiedChains(state, config, host)
	if err != nil {
		return "false (" + textdisplay.Escape(err.Error()) + ")"
	}
	return strconv.FormatBool(len(chains) > 0)
}
