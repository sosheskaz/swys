package http

import (
	"embed"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/sosheskaz/swys/cmd/internal/cli/auth"
	"github.com/sosheskaz/swys/cmd/internal/cli/commandio"
	"github.com/sosheskaz/swys/cmd/internal/cli/encoding"
	"github.com/sosheskaz/swys/cmd/internal/cli/help"
	"github.com/sosheskaz/swys/cmd/internal/cli/tlsconfig"
)

//go:embed guides
var httpGuideFiles embed.FS

const (
	httpRequestShape     = "http-request"
	httpCommandName      = "http"
	http3DNSHintFlag     = "http3-dns-hint"
	httpVersionAuto      = "auto"
	httpVersionFullAuto  = "fullauto"
	httpVersion11        = "1.1"
	httpVersion2         = "2"
	httpVersion3         = "3"
	httpFormatText       = "text"
	httpFormatPlain      = "plain"
	httpFormatRaw        = "raw"
	httpFormatJSON       = "json"
	httpSelectBody       = "body"
	httpSelectResponse   = "response"
	httpEncodingRaw      = encoding.Raw
	httpStdinAuto        = "auto"
	httpStdinNever       = "never"
	httpStdinAlways      = "always"
	httpMediaTypeJSON    = "application/json"
	httpCodingGzip       = "gzip"
	httpInsecureFlagName = tlsconfig.InsecureFlagName
	httpsScheme          = "https"
	httpDataFlagName     = "data"
)

var httpVersions = []string{httpVersionAuto, httpVersionFullAuto, httpVersion11, httpVersion2, httpVersion3}

type httpOptions struct {
	httpVersion      string
	data             string
	jsonData         string
	stdin            string
	format           string
	selection        string
	inputEncoding    string
	encoding         string
	cert             string
	key              string
	ca               string
	serverName       string
	headers          []string
	forms            []string
	files            []string
	resolves         []string
	requestTimeout   time.Duration
	timeout          time.Duration
	maxRedirects     int
	http3DNSHint     bool
	trace            bool
	follow           bool
	fail             bool
	systemCA         bool
	insecure         bool
	insecureNoVerify bool
}

// NewCommand constructs the HTTP command and registers its I/O behavior.
func NewCommand(lifecycle *commandio.Lifecycle) *cobra.Command {
	options := &httpOptions{}
	var prepared *httpPreparedRequest
	command := &cobra.Command{
		Annotations: lifecycle.FlagCompletions.Annotations(),
		Use:         "http URL",
		Aliases:     []string{"rest"},
		Short:       "Make an HTTP request, optionally tracing its connection",
		Long: `Make an HTTP request and stream its response body.

A bare URL uses GET and does not consume stdin. Explicit body selection implies
POST unless --method (-X) selects a standard or custom HTTP method; method
spelling is preserved. Body options include --data, --json, --input, form/file
fields, and --stdin always.
URLs without a scheme default to HTTPS. Use http:// for plain HTTP.
Use --http to require a specific HTTP version on every request, including redirects.
For direct HTTPS, --http fullauto races QUIC (HTTP/3) against TCP/TLS
(HTTP/2 or HTTP/1.1). Add --http3-dns-hint to query configured DNS servers
for an HTTPS record and give advertised HTTP/3 a head start. The default
auto uses TCP.
Use --resolve HOST:PORT:ADDRESS[,ADDRESS] to override direct connection
addresses without changing the URL host or TLS identity.
Explicit methods other than GET and HEAD automatically read non-terminal stdin
unless a body option is supplied. Use --stdin never to disable this behavior.
By default stdout contains the raw response body. Use --select response for
status, headers, and body; --format json writes a report with a base64 body.
--trace writes connection, TLS, and timing diagnostics to stderr.
Only gzip is automatically negotiated and decompressed. Supplying any explicit
Accept-Encoding value disables automatic negotiation and decompression.`,
		Args: validateHTTPArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if prepared == nil {
				return cmd.Help()
			}
			return executeHTTPRequest(cmd, options, prepared)
		},
	}
	lifecycle.Register(command, commandio.Behavior{
		SupportsInput:  true,
		SupportsOutput: true,
		UsesStdin: func(cmd *cobra.Command) bool {
			return auth.UsesStdin(cmd.Flags()) || tlsconfig.UsesStdin(cmd) ||
				httpBodyUsesStdin(cmd, options, cmd.Flag("method").Value.String())
		},
		BeforeIO: func(cmd *cobra.Command, args []string) (func(error) error, error) {
			prepared = nil
			if len(args) == 0 {
				return func(error) error { return nil }, nil
			}
			request, err := prepareHTTPRequest(cmd, args, options)
			if err != nil {
				return nil, err
			}
			prepared = request
			return func(configureErr error) error {
				if configureErr != nil {
					request.cancel()
					prepared = nil
					return errors.Join(configureErr, request.body.Close())
				}
				return nil
			}, nil
		},
		SkipIOIf:              func(_ *cobra.Command, args []string) bool { return len(args) == 0 },
		InputPrepared:         true,
		ClearInheritedStreams: true,
	})
	addHTTPCommandShape(command)
	registerHTTPFlags(command, options)
	registerHTTPSettings(lifecycle.Settings, command, options)
	lifecycle.RegisterCompletion(prepareHTTPCompletion)
	if err := help.RegisterGuides(command, httpGuideFiles); err != nil {
		panic(err)
	}
	return command
}

// RegisterBodyCompletionGroups registers groups that include the root's inherited --input flag.
func RegisterBodyCompletionGroups(command *cobra.Command) {
	command.MarkFlagsMutuallyExclusive("input", httpDataFlagName, httpFormatJSON, "form")
	command.MarkFlagsMutuallyExclusive("input", httpDataFlagName, httpFormatJSON, "file")
}

func addHTTPCommandShape(cmd *cobra.Command) {
	commandio.AddShape(cmd, httpRequestShape)
	commandio.AddShape(cmd, "structured-output")
	commandio.AddShape(cmd, "network")
}

func registerHTTPFlags(cmd *cobra.Command, options *httpOptions) {
	flags := cmd.PersistentFlags()
	flags.StringVar(&options.httpVersion, "http", httpVersionAuto, "HTTP version ("+strings.Join(httpVersions, ", ")+")")
	flags.BoolVar(&options.http3DNSHint, http3DNSHintFlag, false, "query DNS directly for an HTTPS record to prefer HTTP/3 in fullauto")
	flags.StringP("method", "X", http.MethodGet, "HTTP request method")
	mustRegisterHTTPCompletion(cmd, "method", completeHTTPMethod)
	flags.StringArrayVarP(&options.headers, "header", "H", nil, "request header (Name: value); repeatable")
	flags.StringArrayVar(&options.resolves, "resolve", nil, "resolve host:port to numeric address(es); repeatable")
	flags.StringVarP(&options.data, httpDataFlagName, "d", "", "literal raw request body")
	flags.StringVarP(&options.jsonData, httpFormatJSON, "j", "", "JSON body: literal JSON, @file, or @- for stdin")
	flags.StringArrayVar(&options.forms, "form", nil, "URL-encoded form field (name=value); repeatable")
	flags.StringArrayVar(&options.files, "file", nil, "multipart file field (name=path); repeatable")
	flags.StringVar(&options.stdin, "stdin", httpStdinAuto, "stdin body selection (auto, never, always)")
	flags.StringVar(&options.selection, "select", httpSelectBody, "output selection (body, response)")
	flags.StringVarP(&options.format, commandio.FormatFlagName, "f", "", "output format (body: raw, json; response: text, plain, json)")
	flags.StringVarP(&options.encoding, commandio.EncodingFlagName, "e", httpEncodingRaw, "whole output encoding ("+strings.Join(encoding.Names(), ", ")+")")
	flags.StringVar(&options.inputEncoding, commandio.InputEncodingFlagName, httpEncodingRaw,
		"raw/JSON body input encoding ("+strings.Join(encoding.Names(), ", ")+")")
	flags.BoolVar(&options.trace, "trace", false, "include connection, TLS, and timing diagnostics")
	flags.BoolVar(&options.follow, "follow", true, "follow redirects")
	flags.BoolVar(&options.fail, "fail", true, "return an error for HTTP 4xx/5xx, preserving the response body")
	flags.IntVar(&options.maxRedirects, "max-redirects", 10, "maximum number of redirects to follow")
	flags.DurationVarP(&options.timeout, commandio.ConnectTimeoutFlagName, "c", commandio.DefaultNetworkTimeout,
		"connection setup and TLS handshake timeout (0 disables the SwYS deadline, QUIC limits still apply)")
	flags.DurationVarP(&options.requestTimeout, "timeout", "t", 0, "whole request timeout, including upload and response (0 disables)")
	flags.StringVar(&options.cert, tlsconfig.CertFlagName, "", "client certificate chain PEM path")
	flags.StringVarP(&options.key, tlsconfig.KeyFlagName, "k", "", "client private key path")
	flags.StringVar(&options.ca, tlsconfig.CAFlagName, "", "custom CA certificate bundle PEM path")
	flags.BoolVar(&options.systemCA, tlsconfig.SystemCAFlagName, false, "include system roots with --ca")
	flags.StringVar(&options.serverName, tlsconfig.ServerNameFlagName, "", "override TLS SNI and verification name")
	flags.BoolVar(&options.insecure, httpInsecureFlagName, false, "permit every --insecure-* behavior: unverified TLS certificates and cleartext --auth-*")
	flags.BoolVar(&options.insecureNoVerify, tlsconfig.InsecureNoVerifyFlagName, false, tlsconfig.InsecureNoVerifyUsage)
	auth.AddFlags(cmd, flags)
	registerHTTPCompletions(cmd, options)
	tlsconfig.AddArtifactEncodingFlags(cmd, func(*cobra.Command, []string) bool { return true })
	for _, name := range []string{tlsconfig.CertFlagName, tlsconfig.KeyFlagName, tlsconfig.CAFlagName} {
		if err := cmd.MarkPersistentFlagFilename(name); err != nil {
			panic(err)
		}
	}
}

func validateHTTPArgs(cmd *cobra.Command, args []string) error {
	if cmd.Name() == httpCommandName && len(args) == 0 {
		return nil
	}
	_, _, err := httpMethodURL(cmd, args)
	return err
}

func httpMethodURL(cmd *cobra.Command, args []string) (string, *url.URL, error) {
	if len(args) != 1 {
		return "", nil, fmt.Errorf("%w: expected one URL; select a method with --method (-X)", ErrInvalidFlags)
	}
	method, err := cmd.Flags().GetString("method")
	if err != nil {
		return "", nil, fmt.Errorf("read HTTP method: %w", err)
	}
	if !cmd.Flags().Changed("method") {
		stdin, err := cmd.Flags().GetString("stdin")
		if err != nil {
			return "", nil, fmt.Errorf("read HTTP stdin policy: %w", err)
		}
		if httpHasBodySource(cmd) || stdin == httpStdinAlways {
			method = http.MethodPost
		}
	}
	if !httpToken(method) {
		return "", nil, fmt.Errorf("%w: invalid HTTP method %q", ErrInvalidFlags, method)
	}
	address, err := url.Parse(httpURLWithDefaultScheme(args[0]))
	if err != nil {
		return "", nil, &httpURLParseError{cause: err}
	}
	if (address.Scheme != httpCommandName && address.Scheme != "https") || address.Hostname() == "" {
		return "", nil, fmt.Errorf("%w: URL must use http:// or https:// and include a host", ErrInvalidFlags)
	}
	return method, address, nil
}

// The parser's error includes the raw URL, which may contain credentials.
type httpURLParseError struct{ cause error }

func (*httpURLParseError) Error() string   { return "parse HTTP URL: invalid URL syntax" }
func (e *httpURLParseError) Unwrap() error { return e.cause }

func httpURLWithDefaultScheme(address string) string {
	lower := strings.ToLower(address)
	if strings.HasPrefix(lower, "http:/") || strings.HasPrefix(lower, "https:/") {
		return address
	}
	if strings.HasPrefix(address, "//") {
		return "https:" + address
	}
	if schemeEnd := strings.Index(address, "://"); schemeEnd >= 0 && !strings.ContainsAny(address[:schemeEnd], "/?#") {
		return address
	}
	return "https://" + address
}

func httpToken(value string) bool {
	if value == "" {
		return false
	}
	for _, char := range value {
		if char >= 'a' && char <= 'z' || char >= 'A' && char <= 'Z' || char >= '0' && char <= '9' {
			continue
		}
		if !strings.ContainsRune("!#$%&'*+-.^_`|~", char) {
			return false
		}
	}
	return true
}
