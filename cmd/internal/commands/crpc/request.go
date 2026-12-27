package crpc

import (
	"bytes"
	"context"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"

	"connectrpc.com/connect/v2"
	"github.com/spf13/cobra"
	"google.golang.org/protobuf/reflect/protoreflect"

	"github.com/sosheskaz/swys/cmd/internal/cli/artifact"
	"github.com/sosheskaz/swys/cmd/internal/cli/auth"
	"github.com/sosheskaz/swys/cmd/internal/cli/commandio"
	"github.com/sosheskaz/swys/cmd/internal/cli/httpflags"
	"github.com/sosheskaz/swys/cmd/internal/cli/rpcmode"
	clisettings "github.com/sosheskaz/swys/cmd/internal/cli/settings"
	"github.com/sosheskaz/swys/internal/connectrpc"
	"github.com/sosheskaz/swys/internal/contextio"
	"github.com/sosheskaz/swys/internal/dnsquery"
	"github.com/sosheskaz/swys/internal/httpclient"
	"github.com/sosheskaz/swys/internal/netconn"
	"github.com/sosheskaz/swys/internal/protoschema"
	"github.com/sosheskaz/swys/internal/textdisplay"
)

type preparation struct {
	ctx    context.Context //nolint:containedctx // Shared by the streaming call and its deferred output until encoder cleanup.
	cancel context.CancelFunc
	run    func(io.Writer) error
	close  func() error
}

// validatedLine is a command line that passed every check execution performs
// before it reads credentials or TLS material, loads a schema, or uses the network.
type validatedLine struct {
	headers  *connect.Header
	resolver netconn.Resolver
	target   targetSelection
}

// validateLine runs those checks for execution and shell completion alike;
// piped reports whether stdin is a pipe when --stdin auto leaves the choice open.
func validateLine(cmd *cobra.Command, args []string, settings *options, piped func() bool) (validatedLine, error) {
	target, err := selectTarget(cmd, args)
	if err != nil {
		return validatedLine{}, discoveryError(cmd, args, err)
	}
	settings.mode = target.mode
	if err := validateHTTP(cmd, settings, target); err != nil {
		return validatedLine{}, err
	}
	if source, ok := auth.Selected(cmd.Flags()); ok && target.base == nil {
		return validatedLine{}, fmt.Errorf("%w: --%s requires a remote target", ErrInvalidFlags, source)
	}
	if err := validateDiscoveryURL(cmd, args, settings, target); err != nil {
		return validatedLine{}, discoveryError(cmd, args, err)
	}
	secure := target.base != nil && target.base.Scheme == "https"
	if err := validate(cmd, settings, secure, selectsStdin(cmd, settings, piped)); err != nil {
		return validatedLine{}, err
	}
	headers, err := parseHeaders(settings.headers)
	if err != nil {
		return validatedLine{}, err
	}
	if err := auth.RejectHeader(cmd.Flags(), len(headers.Values("Authorization")) != 0, ErrInvalidFlags); err != nil {
		return validatedLine{}, err
	}
	resolver, err := netconn.ParseResolves(settings.resolves)
	if err != nil {
		return validatedLine{}, err
	}
	return validatedLine{target: target, headers: headers, resolver: resolver}, nil
}

// The old --list SERVICE HOST and --describe SYMBOL HOST forms put the
// intended host last. Never send credentials to an inferred origin, even
// during completion. Custom headers can also carry application secrets.
func validateDiscoveryURL(cmd *cobra.Command, args []string, settings *options, target targetSelection) error {
	if target.base == nil || settings.protoset != "" || !hasDiscoveryFlag(cmd) {
		return nil
	}
	if target.mode != rpcmode.List && target.mode != rpcmode.Describe {
		return nil
	}
	address := strings.ToLower(args[0])
	if strings.HasPrefix(address, "https://") || strings.HasPrefix(address, "http://") {
		return nil
	}
	if _, authFlag := auth.Selected(cmd.Flags()); authFlag || settings.cert != "" || len(settings.headers) > 0 {
		return fmt.Errorf("%w: --%s with credentials or --header requires an explicit https:// or http:// URL first", ErrInvalidFlags, target.mode.FlagName())
	}
	return nil
}

func validateHTTP(cmd *cobra.Command, settings *options, target targetSelection) error {
	offline := target.mode.Discovery() && settings.protoset != ""
	if err := clisettings.ValidateQUICPacketSize(cmd, settings.quicInitialPacketSize,
		settings.quicPacketSizeApplies(target), "a direct HTTPS route with --http 3 or --http fullauto"); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidFlags, err)
	}
	if offline {
		if cmd.Flags().Changed(httpflags.HintFlag) {
			return fmt.Errorf("%w: --http3-dns-hint requires a remote operation", ErrInvalidFlags)
		}
		if cmd.Flags().Changed("http") {
			return fmt.Errorf("%w: --http requires a remote operation", ErrInvalidFlags)
		}
		return nil
	}
	if err := httpflags.Validate(settings.httpMode); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidFlags, err)
	}
	if settings.httpMode == httpclient.HTTP11 && (target.mode.Discovery() || settings.reflectSchema || settings.stream == streamBidi) {
		return errDuplexHTTP
	}
	if err := httpclient.ValidateRoute(settings.httpMode, target.base); err != nil {
		return fmt.Errorf("%w: --http %s: %w", ErrInvalidFlags, settings.httpMode, err)
	}
	return nil
}

func (opts *options) quicPacketSizeApplies(target targetSelection) bool {
	return (!target.mode.Discovery() || opts.protoset == "") && httpclient.CanUseQUIC(opts.httpMode, &http.Request{URL: target.base})
}

var errDuplexHTTP = fmt.Errorf("%w: --http 1.1 is incompatible with reflection and bidirectional streaming, which require HTTP/2 or HTTP/3", ErrInvalidFlags)

func prepare(cmd *cobra.Command, args []string, settings *options) (*preparation, error) {
	line, err := validateLine(cmd, args, settings, pipedStdin(cmd))
	if err != nil {
		return nil, err
	}
	target, headers := line.target, line.headers
	if err := applyAuthorization(cmd, headers); err != nil {
		return nil, err
	}
	tlsOptions, err := prepareTLS(cmd, settings)
	if err != nil {
		return nil, err
	}
	settings.tlsConfig = tlsOptions
	connection := connectrpc.Options{
		Hint:     dnsquery.HTTP3Hint(settings.http3DNSHint, dnsquery.DefaultDependencies()),
		HTTPMode: settings.httpMode, TLS: tlsOptions, Resolves: line.resolver, ConnectTimeout: settings.connectTimeout,
		Wait: settings.wait, MaxMessageSize: settings.maxMessageSize,
		QUICInitialPacketSize: uint16(settings.quicInitialPacketSize), //nolint:gosec // Explicit and configured sizes are validated before dialing.
	}
	schema, err := loadSchema(cmd, settings, target, connection, headers)
	if err != nil {
		return nil, discoveryError(cmd, args, err)
	}
	if target.mode.Discovery() {
		output, err := renderDiscovery(schema, settings, target)
		if err != nil {
			return nil, err
		}
		// Protobuf text, like JSON, reads a \u escape in a string as the rune it replaces.
		return preparedBytes(cmd.Context(), textdisplay.EscapeJSONControls(output)), nil
	}
	return prepareInvocation(cmd, settings, target.endpoint, schema, connection, headers)
}

func prepareInvocation(
	cmd *cobra.Command, settings *options, endpoint connectrpc.Endpoint,
	schema *protoschema.Schema, connection connectrpc.Options, headers *connect.Header,
) (*preparation, error) {
	method, kind, err := invocationMethod(cmd, settings, schema, endpoint.Procedure)
	if err != nil {
		return nil, err
	}
	connection.RequireDuplex = kind == connect.StreamTypeBidi
	client, err := connectrpc.NewClient(cmd.Context(), endpoint, connection)
	if err != nil {
		return nil, err
	}
	if kind == connect.StreamTypeUnary {
		output, err := prepareUnary(cmd, settings, client, headers, method, schema)
		if err := errors.Join(err, client.Close()); err != nil {
			return nil, err
		}
		return preparedBytes(cmd.Context(), output), nil
	}
	next, closeInput, err := prepareMessages(cmd, settings, kind, method, schema)
	if err != nil {
		return nil, errors.Join(err, client.Close())
	}
	ctx, cancel := commandio.NetworkSetupContext(cmd.Context(), settings.timeout)
	ctx, call := callContext(ctx, headers)
	return &preparation{
		ctx: ctx, cancel: cancel,
		close: sync.OnceValue(func() error { return errors.Join(client.Close(), closeInput()) }),
		run: func(output io.Writer) error {
			callErr := client.Stream(ctx, kind, next, func(message jsontext.Value) error {
				if err := message.Compact(); err != nil {
					return fmt.Errorf("format response JSON: %w", err)
				}
				if _, err := output.Write(append(textdisplay.EscapeJSONControls(message), '\n')); err != nil {
					return fmt.Errorf("write response: %w", err)
				}
				return nil
			})
			if settings.verbose {
				return errors.Join(safeError(callErr), writeDiagnostics(ctx, cmd.ErrOrStderr(), "Connect", call, callErr, settings.tlsConfig))
			}
			return safeError(callErr)
		},
	}, nil
}

// invocationMethod resolves the procedure in schema, when one is loaded, and
// checks it against --stream and --format.
func invocationMethod(
	cmd *cobra.Command, settings *options, schema *protoschema.Schema, procedure string,
) (protoreflect.MethodDescriptor, connect.StreamType, error) {
	kind, err := streamType(settings.stream)
	if err != nil {
		return nil, 0, err
	}
	method, kind, err := resolveMethod(cmd, settings, schema, procedure, kind)
	if err != nil {
		return nil, 0, err
	}
	if kind == connect.StreamTypeBidi && settings.httpMode == httpclient.HTTP11 {
		return nil, 0, errDuplexHTTP
	}
	// A schema can reveal a multi-response stream only after loading. Its
	// JSONL framing takes precedence over a configured unary format.
	if cmd.Flags().Changed(commandio.FormatFlagName) && settings.format == formatJSON && kind&connect.StreamTypeServer != 0 {
		return nil, 0, fmt.Errorf("%w: multiple-response streams require --format jsonl", ErrInvalidFlags)
	}
	return method, kind, nil
}

func preparedBytes(ctx context.Context, data []byte) *preparation {
	return &preparation{ctx: ctx, cancel: func() {}, close: func() error { return nil }, run: func(writer io.Writer) error {
		if _, err := writer.Write(data); err != nil {
			return fmt.Errorf("write Connect output: %w", err)
		}
		return nil
	}}
}

func callContext(ctx context.Context, headers *connect.Header) (context.Context, *connect.CallInfo) {
	ctx, call := connect.NewClientContext(ctx)
	for name, values := range headers.All() {
		call.RequestHeader().SetValues(name, values)
	}
	return ctx, call
}

func prepareUnary(
	cmd *cobra.Command, settings *options, client *connectrpc.Client,
	headers *connect.Header, method protoreflect.MethodDescriptor, schema *protoschema.Schema,
) ([]byte, error) {
	request, err := readRequest(cmd, settings)
	if err != nil {
		return nil, err
	}
	value, err := validateMessage(request, method, schema)
	if err != nil {
		return nil, err
	}
	ctx, cancel := commandio.NetworkSetupContext(cmd.Context(), settings.timeout)
	defer cancel()
	ctx, call := callContext(ctx, headers)
	response, callErr := client.Unary(ctx, value)
	if settings.verbose {
		if err := writeDiagnostics(ctx, cmd.ErrOrStderr(), "Connect", call, callErr, settings.tlsConfig); err != nil {
			return nil, errors.Join(safeError(callErr), err)
		}
	}
	if callErr != nil {
		return nil, safeError(callErr)
	}
	if settings.format == formatJSONL {
		if err := response.Compact(); err != nil {
			return nil, fmt.Errorf("format response JSON: %w", err)
		}
	}
	return append(textdisplay.EscapeJSONControls(response), '\n'), nil
}

func prepareMessages(
	cmd *cobra.Command, settings *options, kind connect.StreamType,
	method protoreflect.MethodDescriptor, schema *protoschema.Schema,
) (connectrpc.NextMessage, func() error, error) {
	if kind == connect.StreamTypeServer || cmd.Flags().Changed(flagData) {
		data, err := readRequest(cmd, settings)
		if err != nil {
			return nil, nil, err
		}
		value, err := validateMessage(data, method, schema)
		if err != nil {
			return nil, nil, err
		}
		return func(context.Context) (jsontext.Value, error) {
			if value == nil {
				return nil, io.EOF
			}
			message := value
			value = nil
			return message, nil
		}, func() error { return nil }, nil
	}
	decoder, err := commandio.InputDecoderFromCommand(cmd)
	if err != nil {
		return nil, nil, err
	}
	input := io.NopCloser(strings.NewReader(""))
	if requestFileSelected(cmd) {
		input, err = openRequestFile(cmd)
		if err != nil {
			return nil, nil, err
		}
	} else if usesStdin(cmd, settings) {
		input = io.NopCloser(cmd.InOrStdin())
	}
	var lines *connectrpc.JSONLines
	return func(ctx context.Context) (jsontext.Value, error) {
		if lines == nil {
			lines = connectrpc.NewJSONLines(decoder(contextio.NewReader(ctx, input)), settings.maxMessageSize)
		}
		message, err := lines.Next()
		if err != nil {
			return nil, err
		}
		return validateMessage(message, method, schema)
	}, input.Close, nil
}

func requestFileSelected(cmd *cobra.Command) bool {
	return cmd.Flags().Changed(flagInput) && cmd.Flag(flagInput).Value.String() != "-"
}

func openRequestFile(cmd *cobra.Command) (io.ReadCloser, error) {
	file, err := commandio.OpenPreparedInput(cmd.Context(), cmd.Flag(flagInput).Value.String())
	if err != nil {
		return nil, fmt.Errorf("open Connect input: %w", err)
	}
	input, err := contextio.NewOwnedFileReader(cmd.Context(), file)
	if err != nil {
		return nil, fmt.Errorf("prepare Connect input: %w", err)
	}
	return input, nil
}

func readRequest(cmd *cobra.Command, settings *options) ([]byte, error) {
	decoder, err := commandio.InputDecoderFromCommand(cmd)
	if err != nil {
		return nil, err
	}
	var data []byte
	switch {
	case cmd.Flags().Changed(flagData):
		data, err = artifact.Read(decoder(strings.NewReader(settings.data)), int64(settings.maxMessageSize))
	case requestFileSelected(cmd):
		input, openErr := openRequestFile(cmd)
		if openErr != nil {
			return nil, openErr
		}
		data, err = artifact.Read(decoder(input), int64(settings.maxMessageSize))
		err = errors.Join(err, input.Close())
	case usesStdin(cmd, settings):
		data, err = artifact.ReadEncodedSource(cmd.Context(), cmd.InOrStdin(), "-", decoder, int64(settings.maxMessageSize))
	}
	if err != nil {
		return nil, fmt.Errorf("read Connect request: %w", err)
	}
	if len(bytes.TrimSpace(data)) == 0 && !cmd.Flags().Changed(flagData) && !cmd.Flags().Changed(flagInput) {
		return []byte("{}"), nil
	}
	return data, nil
}
