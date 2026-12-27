package http

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/sosheskaz/swys/cmd/internal/cli/auth"
	"github.com/sosheskaz/swys/cmd/internal/cli/certinput"
	"github.com/sosheskaz/swys/cmd/internal/cli/commandio"
	"github.com/sosheskaz/swys/cmd/internal/cli/encoding"
	"github.com/sosheskaz/swys/cmd/internal/cli/httpflags"
	"github.com/sosheskaz/swys/cmd/internal/cli/settings"
	"github.com/sosheskaz/swys/cmd/internal/cli/tlsconfig"
	"github.com/sosheskaz/swys/internal/httpclient"
	"github.com/sosheskaz/swys/internal/version"
)

type httpPreparedRequest struct {
	request   *http.Request
	body      *httpBody
	cancel    context.CancelFunc
	tlsConfig *tls.Config
	resolver  httpResolver
}

func prepareHTTPRequest(cmd *cobra.Command, args []string, options *httpOptions) (*httpPreparedRequest, error) {
	method, address, err := httpMethodURL(cmd, args)
	if err != nil {
		return nil, err
	}
	if err := validateHTTPOptions(cmd, options, method); err != nil {
		return nil, err
	}
	if err := httpclient.ValidateRoute(options.httpVersion, address); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidFlags, err)
	}
	resolver, err := parseHTTPResolves(options.resolves)
	if err != nil {
		return nil, err
	}
	headers, err := prepareHTTPHeaders(cmd, options, method, address)
	if err != nil {
		return nil, err
	}
	config, err := httpTLSConfig(cmd, options)
	if err != nil {
		return nil, err
	}
	ctx := cmd.Context()
	cancel := context.CancelFunc(func() {})
	if options.requestTimeout > 0 {
		ctx, cancel = context.WithTimeout(ctx, options.requestTimeout)
	}
	body, err := prepareHTTPBody(ctx, cmd, options, method)
	if err != nil {
		cancel()
		return nil, err
	}
	request, err := http.NewRequestWithContext(ctx, method, address.String(), body)
	if err != nil {
		cancel()
		return nil, errors.Join(fmt.Errorf("create HTTP request: %w", err), body.Close())
	}
	request.ContentLength = body.length
	if body.length == 0 {
		request.Body = http.NoBody
	} else {
		request.GetBody = body.getBody
	}
	request.Header = headers
	if _, supplied := headers["User-Agent"]; !supplied {
		request.Header.Set("User-Agent", defaultHTTPUserAgent())
	}
	if host := headers.Get("Host"); host != "" {
		request.Host = host
		request.Header.Del("Host")
	}
	if body.contentType != "" && request.Header.Get("Content-Type") == "" {
		request.Header.Set("Content-Type", body.contentType)
	}
	return &httpPreparedRequest{request: request, body: body, cancel: cancel, tlsConfig: config, resolver: resolver}, nil
}

// prepareHTTPHeaders parses --header values and adds any flag-generated Authorization header.
func prepareHTTPHeaders(cmd *cobra.Command, options *httpOptions, method string, address *url.URL) (http.Header, error) {
	headers, err := parseHTTPHeaders(options.headers)
	if err != nil {
		return nil, err
	}
	if err := settings.ValidateQUICPacketSize(cmd, options.quicInitialPacketSize,
		options.quicPacketSizeApplies(method, address, headers), "a QUIC route with --http 3 or --http fullauto"); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidFlags, err)
	}
	if len(options.files) != 0 && headers.Get("Content-Type") != "" {
		return nil, fmt.Errorf("%w: multipart Content-Type is generated with its boundary", ErrInvalidFlags)
	}
	if err := auth.Validate(cmd.Flags(), address.Scheme != httpsScheme, httpBodyUsesStdin(cmd, options, method), ErrInvalidFlags); err != nil {
		return nil, err
	}
	if err := auth.RejectHeader(cmd.Flags(), len(headers.Values("Authorization")) != 0, ErrInvalidFlags); err != nil {
		return nil, err
	}
	if source, selected := auth.Selected(cmd.Flags()); selected && address.User != nil {
		// net/http applies URL credentials only when no Authorization header is present.
		return nil, fmt.Errorf("%w: --%s cannot be combined with URL credentials", ErrInvalidFlags, source)
	}
	value, ok, err := auth.Value(cmd.Context(), cmd.InOrStdin(), cmd.Flags(), os.LookupEnv, ErrInvalidFlags)
	if err != nil {
		return nil, err
	}
	if ok {
		headers.Set("Authorization", value)
	}
	return headers, nil
}

func defaultHTTPUserAgent() string {
	buildVersion := version.Get().Version
	if buildVersion == "" || buildVersion == "(devel)" {
		buildVersion = "dev"
	}
	return "swys/" + buildVersion
}

func validateHTTPOptions(cmd *cobra.Command, options *httpOptions, method string) error {
	if options.httpVersion == httpclient.HTTP3 && httpclient.ReservedHTTP3Method(method) {
		return fmt.Errorf("%w: %s is reserved by the HTTP/3 transport", ErrInvalidFlags, method)
	}
	if err := httpflags.Validate(options.httpVersion); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidFlags, err)
	}
	if options.timeout < 0 || options.requestTimeout < 0 || options.maxRedirects < 0 {
		return fmt.Errorf("%w: timeouts and --max-redirects cannot be negative", ErrInvalidFlags)
	}
	if err := validateHTTPOutputOptions(options, cmd.Flags().Changed(commandio.FormatFlagName)); err != nil {
		return err
	}
	if err := validateHTTPBodySelection(cmd, options); err != nil {
		return err
	}
	return validateHTTPTLSOptions(cmd, options)
}

func (options *httpOptions) quicPacketSizeApplies(method string, address *url.URL, headers http.Header) bool {
	// A fullauto redirect can reach a direct HTTPS origin even when the
	// initial route cannot use QUIC. HTTP/3 requires a direct first hop.
	return options.httpVersion == httpclient.FullAuto && options.follow && options.maxRedirects > 0 && headers.Get("Upgrade") == "" ||
		httpclient.CanUseQUIC(options.httpVersion, &http.Request{URL: address, Method: method, Header: headers})
}

func validateHTTPOutputOptions(options *httpOptions, formatChanged bool) error {
	if options.selection != httpSelectBody && options.selection != httpSelectResponse {
		return fmt.Errorf("%w: --select must be body or response", ErrInvalidFlags)
	}
	if formatChanged && options.format == "" {
		return fmt.Errorf("%w: --format cannot be empty", ErrInvalidFlags)
	}
	format := effectiveHTTPFormat(options)
	if options.selection == httpSelectBody && !httpFormatMatches(options.selection, format) {
		return fmt.Errorf("%w: body --format must be raw or json", ErrInvalidFlags)
	}
	if options.selection == httpSelectResponse && !httpFormatMatches(options.selection, format) {
		return fmt.Errorf("%w: response --format must be text, plain, or json", ErrInvalidFlags)
	}
	if _, err := encoding.GetOutputEncoder(options.encoding); err != nil {
		return err
	}
	if _, err := encoding.GetInputDecoder(options.inputEncoding); err != nil {
		return err
	}
	return nil
}

func effectiveHTTPFormat(options *httpOptions) string {
	if options.format != "" {
		return options.format
	}
	if options.selection == httpSelectResponse {
		return httpFormatText
	}
	return httpFormatRaw
}

func validateHTTPTLSOptions(cmd *cobra.Command, options *httpOptions) error {
	method := cmd.Flag("method").Value.String()
	if err := tlsconfig.ValidateArtifactSources(cmd, true, httpBodyUsesStdin(cmd, options, method), ErrInvalidFlags); err != nil {
		return err
	}
	if (options.cert == "") != (options.key == "") {
		return fmt.Errorf("%w: --cert and --key must be specified together", ErrInvalidFlags)
	}
	if options.systemCA && options.ca == "" {
		return fmt.Errorf("%w: --system-ca requires --ca", ErrInvalidFlags)
	}
	return certinput.ValidatePaths(cmd, append([]string{tlsconfig.CertFlagName, tlsconfig.KeyFlagName, tlsconfig.CAFlagName}, auth.FileFlagNames...)...)
}

func validateHTTPBodySelection(cmd *cobra.Command, options *httpOptions) error {
	sources := 0
	for _, name := range []string{"input", httpDataFlagName, httpFormatJSON} {
		if cmd.Flags().Changed(name) {
			sources++
		}
	}
	hasForm := len(options.forms) != 0 || len(options.files) != 0
	if hasForm {
		sources++
	}
	if sources > 1 {
		return fmt.Errorf("%w: choose one of --input, --data, --json, or form/file fields", ErrInvalidFlags)
	}
	if err := validateHTTPStdinSelection(cmd, options, sources); err != nil {
		return err
	}
	if hasForm && options.inputEncoding != httpEncodingRaw {
		return fmt.Errorf("%w: --input-encoding cannot be combined with form/file fields", ErrInvalidFlags)
	}
	return validateHTTPBodyPaths(cmd, options)
}

func validateHTTPBodyPaths(cmd *cobra.Command, options *httpOptions) error {
	paths, err := httpBodyPaths(cmd, options)
	if err != nil {
		return err
	}
	output := cmd.Flag("output").Value.String()
	output = commandio.NormalizeMainStreamPath(output)
	for _, path := range paths {
		if err := commandio.RejectSameFile(path, output); err != nil {
			return err
		}
	}
	return nil
}

func validateHTTPStdinSelection(cmd *cobra.Command, options *httpOptions, sources int) error {
	if options.stdin != httpStdinAuto && options.stdin != httpStdinNever && options.stdin != httpStdinAlways {
		return fmt.Errorf("%w: --stdin must be auto, never, or always", ErrInvalidFlags)
	}
	input := cmd.Flag("input").Value.String()
	if cmd.Flags().Changed("input") && input == "" {
		return fmt.Errorf("%w: --input requires a path or -", ErrInvalidFlags)
	}
	explicitStdin := input == "-" || cmd.Flags().Changed(httpFormatJSON) && options.jsonData == "@-"
	if options.stdin == httpStdinNever && explicitStdin || options.stdin == httpStdinAlways && sources > 0 && !explicitStdin {
		return fmt.Errorf("%w: --stdin conflicts with the selected body source", ErrInvalidFlags)
	}
	return nil
}

func httpTLSConfig(cmd *cobra.Command, options *httpOptions) (*tls.Config, error) {
	config := &tls.Config{
		MinVersion: tls.VersionTLS12,
		ServerName: options.serverName,
	}
	config.InsecureSkipVerify = tlsconfig.SkipVerifyFlag(cmd.Flags()) != ""
	if err := tlsconfig.AddRootCAs(cmd, config); err != nil {
		return nil, err
	}
	identity, exists, err := tlsconfig.ClientIdentityFromCommand(cmd)
	if err != nil {
		return nil, err
	}
	if exists {
		config.Certificates = []tls.Certificate{identity}
	}
	return config, nil
}

func parseHTTPHeaders(values []string) (http.Header, error) {
	headers := make(http.Header)
	for _, value := range values {
		name, content, exists := strings.Cut(value, ":")
		// Omit header text: a malformed header is often an Authorization credential.
		if !exists || !httpToken(name) {
			return nil, fmt.Errorf("%w: header must be Name: value", ErrInvalidFlags)
		}
		if !httpHeaderValue(content) {
			return nil, fmt.Errorf("%w: invalid value for header %q", ErrInvalidFlags, name)
		}
		if strings.EqualFold(name, "Content-Length") || strings.EqualFold(name, "Transfer-Encoding") {
			return nil, fmt.Errorf("%w: %s is determined by the request body", ErrInvalidFlags, name)
		}
		headers.Add(name, strings.TrimSpace(content))
	}
	if len(headers.Values("Host")) > 1 {
		return nil, fmt.Errorf("%w: Host may only be specified once", ErrInvalidFlags)
	}
	return headers, nil
}

func httpHeaderValue(value string) bool {
	for _, char := range value {
		if char < ' ' && char != '\t' || char == 127 {
			return false
		}
	}
	return true
}
