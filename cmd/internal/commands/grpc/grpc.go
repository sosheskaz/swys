package grpc

import (
	"context"
	"crypto/tls"
	"embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/spf13/cobra"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	grpcencoding "google.golang.org/grpc/encoding"
	grpcproto "google.golang.org/grpc/encoding/proto"
	"google.golang.org/grpc/mem"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	reflectionv1 "google.golang.org/grpc/reflection/grpc_reflection_v1"
	reflectionv1alpha "google.golang.org/grpc/reflection/grpc_reflection_v1alpha"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/encoding/prototext"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/descriptorpb"
	"google.golang.org/protobuf/types/dynamicpb"

	"github.com/sosheskaz/swys/cmd/internal/cli/auth"
	"github.com/sosheskaz/swys/cmd/internal/cli/certinput"
	"github.com/sosheskaz/swys/cmd/internal/cli/commandio"
	"github.com/sosheskaz/swys/cmd/internal/cli/encoding"
	"github.com/sosheskaz/swys/cmd/internal/cli/help"
	"github.com/sosheskaz/swys/cmd/internal/cli/presentation"
	"github.com/sosheskaz/swys/cmd/internal/cli/rpcmode"
	"github.com/sosheskaz/swys/cmd/internal/cli/settings"
	"github.com/sosheskaz/swys/cmd/internal/cli/tlsconfig"
	"github.com/sosheskaz/swys/internal/contextio"
	"github.com/sosheskaz/swys/internal/protoschema"
	"github.com/sosheskaz/swys/internal/textdisplay"
)

//go:embed guides
var grpcGuideFiles embed.FS

const (
	grpcRequestShape       = "grpc-request"
	grpcDefaultMessageSize = 16 << 20
	grpcDescriptorBytes    = protoschema.MaxBytes
	grpcReflectionOverhead = 64 << 10
)

type grpcOptions struct { //nolint:govet // group resolved presentation and related flag values
	outputPresentation     textdisplay.Options
	diagnosticPresentation textdisplay.Options
	list                   string
	describe               string
	template               string
	protoset               string
	data                   string
	headers                []string
	format                 string
	ca                     string
	cert                   string
	key                    string
	serverName             string
	timeout                time.Duration
	maxMessageSize         int
	plaintext              bool
	systemCA               bool
	insecure               bool
	insecureNoVerify       bool
	verbose                bool
	// tlsConfig is the dialed configuration, kept so diagnostics can report tolerated verification failures.
	tlsConfig *tls.Config
}

func (options *grpcOptions) skipVerify() bool {
	return options.insecure || options.insecureNoVerify
}

type grpcPreparation struct {
	output      []byte
	diagnostics []byte
}

type grpcCallDetails struct {
	header  metadata.MD
	trailer metadata.MD
	peer    peer.Peer
	status  *status.Status
}

type grpcStatusDiagnosticError struct { //nolint:govet // field names make the diagnostic wrapper's intent explicit
	operation string
	status    *status.Status
	cause     error
}

type grpcTLSCapture struct { //nolint:govet // mutex and captured interface form one small synchronized state
	mu       sync.Mutex
	authInfo credentials.AuthInfo
}

func (capture *grpcTLSCapture) store(authInfo credentials.AuthInfo) {
	capture.mu.Lock()
	defer capture.mu.Unlock()
	capture.authInfo = authInfo
}

func (capture *grpcTLSCapture) load() credentials.AuthInfo {
	capture.mu.Lock()
	defer capture.mu.Unlock()
	return capture.authInfo
}

type grpcCapturingCredentials struct {
	credentials.TransportCredentials
	capture *grpcTLSCapture
}

// ClientHandshake records the peer authentication state returned by the underlying credentials.
func (creds *grpcCapturingCredentials) ClientHandshake(
	ctx context.Context,
	authority string,
	rawConnection net.Conn,
) (net.Conn, credentials.AuthInfo, error) {
	connection, authInfo, err := creds.TransportCredentials.ClientHandshake(ctx, authority, rawConnection)
	if err != nil {
		return connection, authInfo, fmt.Errorf("perform gRPC client handshake: %w", err)
	}
	creds.capture.store(authInfo)
	return connection, authInfo, nil
}

// Clone copies the underlying credentials while retaining the connection-state capture.
func (creds *grpcCapturingCredentials) Clone() credentials.TransportCredentials {
	return &grpcCapturingCredentials{
		TransportCredentials: creds.TransportCredentials.Clone(),
		capture:              creds.capture,
	}
}

func (err *grpcStatusDiagnosticError) Error() string {
	return fmt.Sprintf(
		"%s: %s: %s",
		err.operation,
		err.status.Code(),
		formatGRPCStatusMessage(err.status.Message()),
	)
}

func (err *grpcStatusDiagnosticError) Unwrap() error { return err.cause }

// GRPCStatus preserves the original status code without exposing its unescaped message.
func (err *grpcStatusDiagnosticError) GRPCStatus() *status.Status { return err.status }

const (
	grpcFormatText  = "text"
	grpcFormatPlain = "plain"
	grpcFormatJSON  = "json"
)

// NewCommand constructs the gRPC command and registers its I/O behavior.
func NewCommand(lifecycle *commandio.Lifecycle) *cobra.Command {
	command, _ := newGRPCCommand(lifecycle)
	return command
}

func newGRPCCommand(lifecycle *commandio.Lifecycle) (*cobra.Command, *grpcOptions) {
	options := &grpcOptions{}
	completion := &grpcCompletionLine{}
	var prepared *grpcPreparation
	var pending *grpcPreparation
	command := &cobra.Command{
		Annotations: lifecycle.FlagCompletions.Annotations(),
		Use:         "grpc [HOST:PORT] [SERVICE/METHOD]",
		Short:       "Discover gRPC schemas and invoke unary methods",
		Args:        cobra.MaximumNArgs(2),
		RunE: func(cmd *cobra.Command, _ []string) error {
			if prepared == nil {
				return commandio.ErrPreparedOutputUnavailable
			}
			if len(prepared.diagnostics) != 0 {
				if _, err := cmd.ErrOrStderr().Write(prepared.diagnostics); err != nil {
					return fmt.Errorf("write gRPC diagnostics: %w", err)
				}
			}
			output, writer, err := commandio.TakePrepared(cmd)
			if err != nil {
				return err
			}
			// Protobuf text, like JSON, reads a \u escape in a string as the rune it replaces.
			if _, err := writer.Write(textdisplay.EscapeJSONControls(output)); err != nil {
				return fmt.Errorf("write gRPC output: %w", err)
			}
			return nil
		},
	}
	lifecycle.Register(command, commandio.Behavior{
		SupportsInput:  true,
		SupportsOutput: true,
		UsesStdin:      grpcUsesStdin,
		BeforeIO: func(cmd *cobra.Command, args []string) (func(error) error, error) {
			prepared, pending = nil, nil
			result, err := prepareGRPC(cmd, args, options)
			if err != nil {
				return nil, err
			}
			pending = result
			return func(configureErr error) error {
				if configureErr != nil {
					pending = nil
					return configureErr
				}
				prepared = result
				commandio.AppendCleanup(cmd, func() { prepared, pending = nil, nil })
				return nil
			}, nil
		},
		InputPrepared:         true,
		ClearInheritedStreams: true,
		Prepare: func(*cobra.Command, io.Reader) ([]byte, error) {
			if pending == nil {
				return nil, commandio.ErrPreparedOutputUnavailable
			}
			return pending.output, nil
		},
	})
	commandio.AddShape(command, grpcRequestShape)
	commandio.AddShape(command, "structured-output")
	commandio.AddShape(command, "network")
	commandio.AddOutputEncodingFlag(command)
	flags := command.PersistentFlags()
	flags.StringVar(&options.list, "list", "", "list methods in a service")
	flags.StringVar(&options.describe, "describe", "", "describe a protobuf symbol")
	flags.StringVar(&options.template, grpcTemplateFlagName, "", "print an editable protobuf JSON request for a unary SERVICE/METHOD")
	flags.StringVar(&options.protoset, "protoset", "", "read descriptors from a FileDescriptorSet instead of reflection")
	flags.StringVarP(&options.data, "data", "d", "", "literal protobuf JSON request")
	flags.StringArrayVarP(&options.headers, "header", "H", nil, "request metadata (name: value); repeatable")
	flags.StringVarP(&options.format, commandio.FormatFlagName, "f", "", "output format (text, plain, json); discovery defaults to text, invocation to json")
	flags.DurationVarP(&options.timeout, "timeout", "t", commandio.DefaultNetworkTimeout, "overall connection, reflection, and invocation timeout (0 disables)")
	flags.IntVar(&options.maxMessageSize, "max-message-size", grpcDefaultMessageSize, "maximum sent and received protobuf message size in bytes")
	flags.BoolVar(&options.plaintext, "plaintext", false, "use plaintext HTTP/2 instead of TLS")
	flags.StringVar(&options.ca, tlsconfig.CAFlagName, "", "custom CA certificate bundle PEM path")
	flags.BoolVar(&options.systemCA, "system-ca", false, "include system roots with --ca")
	flags.StringVar(&options.serverName, "servername", "", "override TLS SNI and verification name")
	flags.StringVar(&options.cert, tlsconfig.CertFlagName, "", "client certificate chain PEM path")
	flags.StringVarP(&options.key, tlsconfig.KeyFlagName, "k", "", "client private key path")
	flags.BoolVar(&options.insecure, grpcInsecureFlagName, false, "permit every --insecure-* behavior: unverified TLS certificates and cleartext --auth-*")
	flags.BoolVar(&options.insecureNoVerify, tlsconfig.InsecureNoVerifyFlagName, false, tlsconfig.InsecureNoVerifyUsage)
	auth.AddFlags(command, flags)
	flags.BoolVarP(&options.verbose, "verbose", "v", false, "write status, metadata, and TLS details to stderr")
	registerGRPCCompletion(command, options, completion)
	lifecycle.RegisterCompletion(func(completionCmd *cobra.Command, args []string) {
		completion.args = prepareGRPCCompletion(completionCmd, args, command)
	})
	commandio.RegisterFlagCompletion(command, commandio.FormatFlagName, func() []string {
		if options.template != "" {
			return []string{grpcFormatJSON}
		}
		return []string{grpcFormatText, grpcFormatPlain, grpcFormatJSON}
	})
	tlsconfig.AddArtifactEncodingFlags(command, grpcTLSCompletionApplicable)
	registerGRPCSettings(lifecycle.Settings, command)
	tlsconfig.RegisterArtifactEncodingCompletion(lifecycle,
		func() *cobra.Command { return NewCommand(commandio.NewLifecycle()) }, grpcTLSCompletionApplicable)
	for _, name := range []string{tlsconfig.CAFlagName, tlsconfig.CertFlagName, tlsconfig.KeyFlagName, "protoset"} {
		if err := command.MarkPersistentFlagFilename(name); err != nil {
			panic(err)
		}
	}
	if err := help.RegisterGuides(command, grpcGuideFiles); err != nil {
		panic(err)
	}
	return command, options
}

type grpcAction struct {
	rpcmode.Positionals
	mode rpcmode.Mode
}

func grpcActionFor(cmd *cobra.Command, args []string) grpcAction {
	action := grpcAction{Positionals: rpcmode.Args(args, rpcmode.Invoke, false)}
	if action.HasTarget {
		return action
	}
	for _, mode := range []rpcmode.Mode{rpcmode.List, rpcmode.Describe, rpcmode.Template} {
		if cmd.Flags().Changed(mode.FlagName()) {
			action.mode = mode
			action.Target = cmd.Flag(mode.FlagName()).Value.String()
			action.HasTarget = true
			break
		}
	}
	return action
}

func (a grpcAction) invokes() bool { return a.mode == rpcmode.Invoke && a.HasTarget }

func (a grpcAction) selection(mode rpcmode.Mode) string {
	if a.mode == mode {
		return a.Target
	}
	return ""
}

//nolint:gocognit,gocyclo,nestif // ordered state contract remains visible
func prepareGRPC(cmd *cobra.Command, args []string, options *grpcOptions) (*grpcPreparation, error) {
	action := grpcActionFor(cmd, args)
	selector := action.Target
	payloadStdin := action.invokes() && grpcRequestUsesStdin(cmd)
	if err := validateGRPCOptions(cmd, action, payloadStdin, options); err != nil {
		return nil, err
	}
	options.outputPresentation = presentation.Output(cmd)
	options.diagnosticPresentation = presentation.Diagnostics(cmd)
	md, err := parseGRPCMetadata(options.headers)
	if err != nil {
		return nil, err
	}
	if err := applyGRPCAuthorization(cmd, md); err != nil {
		return nil, err
	}
	commandCtx := cmd.Context()
	var requestData []byte
	if action.invokes() {
		requestData, err = readGRPCRequest(commandCtx, cmd, options)
		if err != nil {
			return nil, err
		}
	}
	ctx, cancel := grpcOverallContext(commandCtx, options.timeout)
	defer cancel()
	ctx = metadata.NewOutgoingContext(ctx, md)

	var conn *grpc.ClientConn
	var tlsCapture *grpcTLSCapture
	var schema *grpcSchema
	var reflectionDetails grpcCallDetails
	if cmd.Flags().Changed("protoset") {
		schema, err = loadGRPCProtoset(ctx, options.protoset)
	} else {
		conn, tlsCapture, err = dialGRPC(cmd, action.Endpoint, options)
		if err == nil {
			defer conn.Close() //nolint:errcheck // command is complete and the response is already prepared
			schema, reflectionDetails, err = reflectGRPCSchema(ctx, conn, action.symbol())
			if options.verbose && err != nil {
				applyGRPCTLSCapture(&reflectionDetails, tlsCapture)
				if diagnosticErr := writeGRPCDiagnostics(cmd.ErrOrStderr(), options, reflectionDetails); diagnosticErr != nil {
					return nil, errors.Join(grpcStatusError("discover gRPC schema", err), diagnosticErr)
				}
			}
		}
	}
	if err != nil {
		return nil, grpcStatusError("discover gRPC schema", err)
	}

	if !action.invokes() {
		output, renderErr := renderGRPCDiscovery(schema, action, options)
		if renderErr != nil {
			return nil, renderErr
		}
		result := &grpcPreparation{output: output}
		if options.verbose {
			applyGRPCTLSCapture(&reflectionDetails, tlsCapture)
			if reflectionDetails.status == nil {
				reflectionDetails.status = status.New(codes.OK, "")
			}
			result.diagnostics = grpcDiagnostics(options, reflectionDetails)
		}
		return result, nil
	}
	if conn == nil {
		conn, tlsCapture, err = dialGRPC(cmd, action.Endpoint, options)
		if err != nil {
			return nil, err
		}
		defer conn.Close() //nolint:errcheck // command is complete and the response is already prepared
	}
	method, err := schema.findMethod(selector)
	if err != nil {
		return nil, err
	}
	if err := requireUnaryGRPCMethod(method, selector); err != nil {
		return nil, err
	}
	types := dynamicpb.NewTypes(schema.files)
	request := dynamicpb.NewMessage(method.Input())
	if len(requestData) == 0 {
		requestData = []byte("{}")
	}
	if err := (protojson.UnmarshalOptions{Resolver: types, DiscardUnknown: false}).Unmarshal(requestData, request); err != nil {
		return nil, fmt.Errorf("parse protobuf JSON request: %w", err)
	}
	if proto.Size(request) > options.maxMessageSize {
		return nil, fmt.Errorf(
			"%w: request is %d bytes, maximum is %d",
			ErrMessageLimit,
			proto.Size(request),
			options.maxMessageSize,
		)
	}
	response := dynamicpb.NewMessage(method.Output())
	var header, trailer metadata.MD
	var remotePeer peer.Peer
	err = conn.Invoke(
		ctx,
		"/"+selector,
		request,
		response,
		grpc.Header(&header),
		grpc.Trailer(&trailer),
		grpc.Peer(&remotePeer),
		grpc.MaxCallSendMsgSize(options.maxMessageSize),
		grpc.MaxCallRecvMsgSize(options.maxMessageSize),
		grpc.ForceCodecV2(grpcResponseCodec{CodecV2: grpcencoding.GetCodecV2(grpcproto.Name), types: types}),
	)
	details := grpcCallDetails{header: header, trailer: trailer, peer: remotePeer, status: status.Convert(err)}
	applyGRPCTLSCapture(&details, tlsCapture)
	if err != nil {
		err = grpcInvokeFailure(ctx, err, &details)
		if options.verbose {
			if diagnosticErr := writeGRPCDiagnostics(cmd.ErrOrStderr(), options, details); diagnosticErr != nil {
				return nil, errors.Join(err, diagnosticErr)
			}
		}
		return nil, err
	}
	format := options.format
	if format == "" {
		format = grpcFormatJSON
	}
	output, err := marshalGRPCResponse(response, types, format)
	if err != nil {
		return nil, err
	}
	output = append(output, '\n')
	if format != grpcFormatJSON {
		output = styleGRPCText(output, options.outputPresentation.Rich)
	}
	result := &grpcPreparation{output: output}
	if options.verbose {
		result.diagnostics = grpcDiagnostics(options, details)
	}
	return result, nil
}

// grpcResponseCodec keeps protobuf request marshaling and resolves extensions in
// the unary response against the descriptors selected for this call.
type grpcResponseCodec struct {
	grpcencoding.CodecV2
	types *dynamicpb.Types
}

// Name leaves the wire subtype empty so ForceCodecV2 preserves application/grpc.
func (grpcResponseCodec) Name() string { return "" }

// Unmarshal uses the call's resolver for dynamic replies and the stock codec's buffer lifetime.
//
//nolint:wrapcheck // gRPC wraps codec errors with decoding context and an RPC status.
func (codec grpcResponseCodec) Unmarshal(data mem.BufferSlice, value any) error {
	response, ok := value.(*dynamicpb.Message)
	if !ok {
		return codec.CodecV2.Unmarshal(data, value)
	}
	buf := data.MaterializeToBuffer(mem.DefaultBufferPool())
	defer buf.Free()
	return (proto.UnmarshalOptions{Resolver: codec.types}).Unmarshal(buf.ReadOnlyData(), response)
}

func requireUnaryGRPCMethod(method protoreflect.MethodDescriptor, selector string) error {
	if method.IsStreamingClient() || method.IsStreamingServer() {
		return fmt.Errorf("%w: method %q is streaming; only unary invocation is supported", errUnsupportedGRPC, selector)
	}
	return nil
}

func renderGRPCDiscovery(schema *grpcSchema, action grpcAction, options *grpcOptions) ([]byte, error) {
	if action.mode == rpcmode.Template {
		return schema.template(action.Target)
	}
	selection, err := schema.selectDiscovery(action.selection(rpcmode.List), action.selection(rpcmode.Describe))
	if err != nil {
		return nil, err
	}
	format := options.format
	if format == "" {
		format = grpcFormatText
	}
	output, err := selection.render(format)
	if err != nil {
		return nil, err
	}
	if format != grpcFormatJSON {
		output = styleGRPCText(output, options.outputPresentation.Rich)
	}
	return output, nil
}

func marshalGRPCResponse(response proto.Message, types *dynamicpb.Types, format string) ([]byte, error) {
	var output []byte
	var err error
	if format == grpcFormatText || format == grpcFormatPlain {
		output, err = (prototext.MarshalOptions{Resolver: types}).Marshal(response)
	} else {
		output, err = (protojson.MarshalOptions{Resolver: types}).Marshal(response)
	}
	if err != nil {
		return nil, fmt.Errorf("serialize protobuf %s response: %w", format, err)
	}
	return output, nil
}

func validateGRPCEndpoint(cmd *cobra.Command, action grpcAction) error {
	if !action.HasEndpoint {
		if !cmd.Flags().Changed("protoset") {
			return fmt.Errorf("%w: provide HOST:PORT, or --protoset for offline discovery", ErrInvalidOptions)
		}
		if source, ok := auth.Selected(cmd.Flags()); ok {
			return fmt.Errorf("%w: --%s requires HOST:PORT", ErrInvalidOptions, source)
		}
		return nil
	}
	endpoint := action.Endpoint
	host, portText, err := net.SplitHostPort(endpoint)
	invalidHostCharacter := func(char rune) bool {
		return unicode.IsSpace(char) || char < ' ' || char == 127
	}
	if err != nil || host == "" || strings.IndexFunc(host, invalidHostCharacter) >= 0 {
		return fmt.Errorf("%w: endpoint %q requires a host and numeric port", ErrInvalidOptions, endpoint)
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("%w: endpoint %q port must be from 1 to 65535", ErrInvalidOptions, endpoint)
	}
	return nil
}

//nolint:gocognit,gocyclo // ordered local validation must complete before any side effect
func validateGRPCOptions(cmd *cobra.Command, action grpcAction, payloadStdin bool, options *grpcOptions) error {
	if err := validateGRPCEndpoint(cmd, action); err != nil {
		return err
	}
	selector, selectorPresent := action.selection(rpcmode.Invoke), action.invokes()
	listChanged := cmd.Flags().Changed("list")
	describeChanged := cmd.Flags().Changed("describe")
	templateChanged := cmd.Flags().Changed(grpcTemplateFlagName)
	if listChanged && options.list == "" {
		return fmt.Errorf("%w: --list must not be empty", ErrInvalidOptions)
	}
	if describeChanged && options.describe == "" {
		return fmt.Errorf("%w: --describe must not be empty", ErrInvalidOptions)
	}
	if templateChanged && options.template == "" {
		return fmt.Errorf("%w: --template must not be empty", ErrInvalidOptions)
	}
	if selectorPresent && selector == "" {
		return fmt.Errorf("%w: method selector must not be empty", ErrInvalidOptions)
	}
	if cmd.Flags().Changed("protoset") && options.protoset == "" {
		return fmt.Errorf("%w: --protoset must not be empty", ErrInvalidOptions)
	}
	if !action.invokes() && (cmd.Flags().Changed("data") || cmd.Flags().Changed("input")) {
		return fmt.Errorf("%w: --data and --input require a method selector", ErrInvalidOptions)
	}
	selectors := 0
	for _, selected := range []bool{selectorPresent, listChanged, describeChanged, templateChanged} {
		if selected {
			selectors++
		}
	}
	if selectors > 1 {
		return fmt.Errorf("%w: method, --list, --describe, and --template are mutually exclusive", ErrInvalidOptions)
	}
	if selector != "" && !validGRPCMethodSelector(selector) {
		return fmt.Errorf("%w: method selector %q must be SERVICE/METHOD", ErrInvalidOptions, selector)
	}
	if options.template != "" && !validGRPCMethodSelector(options.template) {
		return fmt.Errorf("%w: --template %q must be SERVICE/METHOD", ErrInvalidOptions, options.template)
	}
	if options.timeout < 0 {
		return fmt.Errorf("%w: --timeout cannot be negative", ErrInvalidOptions)
	}
	if !settings.ValidRPCMessageSize(options.maxMessageSize) {
		return fmt.Errorf("%w: --max-message-size must be positive and allow a safe JSON limit", ErrInvalidOptions)
	}
	if cmd.Flags().Changed(commandio.FormatFlagName) && options.format == "" {
		return fmt.Errorf("%w: --format must be text, plain, or json", ErrInvalidOptions)
	}
	if options.format != "" && options.format != grpcFormatText && options.format != grpcFormatPlain && options.format != grpcFormatJSON {
		return fmt.Errorf("%w: --format must be text, plain, or json", ErrInvalidOptions)
	}
	if templateChanged && options.format != "" && options.format != grpcFormatJSON {
		return fmt.Errorf("%w: --template emits protobuf JSON; --format must be json", ErrInvalidOptions)
	}
	outputEncoding, err := cmd.Flags().GetString(commandio.EncodingFlagName)
	if err != nil {
		return fmt.Errorf("read encoding flag: %w", err)
	}
	if _, err := encoding.GetOutputEncoder(outputEncoding); err != nil {
		return err
	}
	if cmd.Flags().Changed("data") && cmd.Flags().Changed("input") {
		return fmt.Errorf("%w: --data and --input are mutually exclusive", ErrInvalidOptions)
	}
	if err := validateGRPCTLSOptionCombinations(options); err != nil {
		return err
	}
	if err := tlsconfig.ValidateArtifactSources(cmd, !options.plaintext, payloadStdin, ErrInvalidOptions); err != nil {
		return err
	}
	if err := auth.Validate(cmd.Flags(), options.plaintext, payloadStdin, ErrInvalidOptions); err != nil {
		return err
	}
	certPaths := append([]string{tlsconfig.CertFlagName, tlsconfig.KeyFlagName, tlsconfig.CAFlagName}, auth.FileFlagNames...)
	if err := certinput.ValidatePaths(cmd, certPaths...); err != nil {
		return err
	}
	identityInput := ""
	if cmd.Flags().Changed("input") {
		input, err := cmd.Flags().GetString("input")
		if err != nil || input == "" {
			return fmt.Errorf("%w: --input requires a path or -", ErrInvalidOptions)
		}
		identityInput = commandio.NormalizeMainStreamPath(input)
	}
	output, err := cmd.Flags().GetString("output")
	if err != nil {
		return fmt.Errorf("read output flag: %w", err)
	}
	output = commandio.NormalizeMainStreamPath(output)
	if err := commandio.RejectSameFile(identityInput, output); err != nil {
		return err
	}
	return commandio.RejectSameFile(options.protoset, output)
}

func validateGRPCTLSOptionCombinations(options *grpcOptions) error {
	// --insecure* flags only permit failures, so they are harmless with --plaintext.
	if options.plaintext && (options.ca != "" || options.systemCA || options.serverName != "" || options.cert != "" || options.key != "") {
		return fmt.Errorf("%w: --plaintext conflicts with TLS flags", ErrInvalidOptions)
	}
	if (options.cert == "") != (options.key == "") {
		return fmt.Errorf("%w: --cert and --key must be specified together", ErrInvalidOptions)
	}
	if options.systemCA && options.ca == "" {
		return fmt.Errorf("%w: --system-ca requires --ca", ErrInvalidOptions)
	}
	return nil
}

func applyGRPCAuthorization(cmd *cobra.Command, md metadata.MD) error {
	if err := auth.RejectHeader(cmd.Flags(), len(md["authorization"]) != 0, ErrInvalidOptions); err != nil {
		return err
	}
	value, ok, err := auth.Value(cmd.Context(), cmd.InOrStdin(), cmd.Flags(), os.LookupEnv, ErrInvalidOptions)
	if ok {
		md.Set("authorization", value)
	}
	return err
}

func validGRPCMethodSelector(selector string) bool {
	service, method, ok := strings.Cut(selector, "/")
	return ok && service != "" && method != "" && !strings.Contains(method, "/") && strings.IndexFunc(selector, unicode.IsSpace) < 0
}

func grpcOverallContext(parent context.Context, timeout time.Duration) (context.Context, context.CancelFunc) {
	if timeout == 0 {
		return context.WithCancel(parent)
	}
	return context.WithTimeout(parent, timeout)
}

func parseGRPCMetadata(values []string) (metadata.MD, error) {
	result := metadata.MD{}
	for _, value := range values {
		key, content, ok := strings.Cut(value, ":")
		if !ok || key == "" {
			// Omit the value: a malformed header is often an Authorization credential.
			return nil, fmt.Errorf("%w: header must be name: value", ErrInvalidMetadata)
		}
		if strings.ContainsFunc(key, func(char rune) bool { return !validGRPCMetadataKeyRune(char) }) {
			return nil, fmt.Errorf("%w key %q", ErrInvalidMetadata, key)
		}
		// Lowercase only after the ASCII check: Unicode folding maps some non-ASCII
		// runes, such as the Kelvin sign, to ASCII letters.
		key = strings.ToLower(key)
		if reservedGRPCMetadataKey(key) {
			return nil, fmt.Errorf("%w: reserved key %q", ErrInvalidMetadata, key)
		}
		if strings.ContainsFunc(content, nonPrintableASCII) {
			return nil, fmt.Errorf("%w: non-printable ASCII value in %q", ErrInvalidMetadata, key)
		}
		content = strings.Trim(content, " ")
		if strings.HasSuffix(key, "-bin") {
			decoded, err := base64.StdEncoding.DecodeString(content)
			if err != nil {
				return nil, fmt.Errorf("decode binary gRPC metadata %q: %w", key, err)
			}
			content = string(decoded)
		}
		result.Append(key, content)
	}
	return result, nil
}

func validGRPCMetadataKeyRune(char rune) bool {
	return char >= 'a' && char <= 'z' || char >= 'A' && char <= 'Z' || char >= '0' && char <= '9' || strings.ContainsRune("-_.", char)
}

func nonPrintableASCII(char rune) bool {
	return char < ' ' || char > '~'
}

func reservedGRPCMetadataKey(key string) bool {
	if strings.HasPrefix(key, "grpc-") {
		return true
	}
	switch key {
	case "connection", "content-type", "host", "keep-alive", "proxy-connection", "te", "transfer-encoding", "upgrade", "user-agent":
		return true
	default:
		return false
	}
}

func dialGRPC(cmd *cobra.Command, endpoint string, options *grpcOptions) (*grpc.ClientConn, *grpcTLSCapture, error) {
	transport, err := grpcTransportCredentials(cmd, endpoint, options)
	if err != nil {
		return nil, nil, err
	}
	var capture *grpcTLSCapture
	if !options.plaintext {
		capture = &grpcTLSCapture{}
		transport = &grpcCapturingCredentials{TransportCredentials: transport, capture: capture}
	}
	target := (&url.URL{Scheme: "dns", Path: "/" + endpoint}).String()
	connection, err := grpc.NewClient(
		target,
		grpc.WithTransportCredentials(transport),
		grpc.WithDisableServiceConfig(),
	)
	if err != nil {
		return nil, nil, fmt.Errorf("create gRPC client: %w", err)
	}
	return connection, capture, nil
}

func applyGRPCTLSCapture(details *grpcCallDetails, capture *grpcTLSCapture) {
	if details.peer.AuthInfo == nil && capture != nil {
		details.peer.AuthInfo = capture.load()
	}
}

func grpcTransportCredentials(cmd *cobra.Command, endpoint string, options *grpcOptions) (credentials.TransportCredentials, error) {
	if options.plaintext {
		return insecure.NewCredentials(), nil
	}
	host, _, err := net.SplitHostPort(endpoint)
	if err != nil {
		return nil, fmt.Errorf("parse gRPC endpoint %q: %w", endpoint, err)
	}
	config := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: options.serverName}
	config.InsecureSkipVerify = options.skipVerify()
	if config.ServerName == "" {
		config.ServerName = host
	}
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
	options.tlsConfig = config
	return credentials.NewTLS(config), nil
}

func grpcUsesStdin(cmd *cobra.Command) bool {
	args := cmd.Flags().Args()
	action := grpcActionFor(cmd, args)
	invokes := action.invokes() && action.Target != ""
	dials := invokes || !cmd.Flags().Changed("protoset")
	return auth.UsesStdin(cmd.Flags()) || dials && tlsconfig.UsesStdin(cmd) ||
		invokes && grpcRequestUsesStdin(cmd)
}

func grpcRequestUsesStdin(cmd *cobra.Command) bool {
	if cmd.Flags().Changed("data") {
		return false
	}
	if cmd.Flags().Changed("input") {
		return cmd.Flag("input").Value.String() == "-"
	}
	return !commandio.InputIsTerminal(cmd.InOrStdin())
}

func readGRPCRequest(ctx context.Context, cmd *cobra.Command, options *grpcOptions) ([]byte, error) {
	limit := int64(options.maxMessageSize) * 4
	if cmd.Flags().Changed("data") {
		if int64(len(options.data)) > limit {
			return nil, fmt.Errorf("%w: request JSON exceeds %d bytes", ErrMessageLimit, limit)
		}
		return []byte(options.data), nil
	}
	reader := cmd.InOrStdin()
	if cmd.Flags().Changed("input") {
		path, err := cmd.Flags().GetString("input")
		if err != nil {
			return nil, fmt.Errorf("read input flag: %w", err)
		}
		if path != "-" {
			return readGRPCRequestFile(ctx, path, limit)
		}
	} else if !grpcRequestUsesStdin(cmd) {
		return []byte("{}"), nil
	}
	return readGRPCRequestReader(ctx, reader, limit)
}

func readGRPCRequestReader(ctx context.Context, reader io.Reader, limit int64) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("read gRPC request JSON: %w", context.Cause(ctx))
	}
	readCtx, cancelRead := context.WithCancelCause(ctx)
	defer cancelRead(nil)
	data, err := io.ReadAll(io.LimitReader(contextio.NewReader(readCtx, reader), limit+1))
	if err != nil {
		return nil, fmt.Errorf("read gRPC request JSON: %w", err)
	}
	return validateGRPCRequestSize(data, limit)
}

func readGRPCRequestFile(ctx context.Context, path string, limit int64) ([]byte, error) {
	file, err := commandio.OpenPreparedInput(ctx, path)
	if err != nil {
		return nil, fmt.Errorf("read gRPC request JSON: %w", err)
	}
	reader, err := contextio.NewOwnedFileReader(ctx, file)
	if err != nil {
		return nil, fmt.Errorf("read gRPC request JSON: %w", err)
	}
	data, readErr := io.ReadAll(io.LimitReader(reader, limit+1))
	closeErr := reader.Close()
	if ctxErr := ctx.Err(); ctxErr != nil {
		readErr = context.Cause(ctx)
	} else if readErr == nil && closeErr != nil {
		readErr = fmt.Errorf("close gRPC input %q: %w", path, closeErr)
	}
	if readErr != nil {
		return nil, fmt.Errorf("read gRPC request JSON: %w", readErr)
	}
	return validateGRPCRequestSize(data, limit)
}

func validateGRPCRequestSize(data []byte, limit int64) ([]byte, error) {
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%w: request JSON exceeds %d bytes", ErrMessageLimit, limit)
	}
	return data, nil
}

type grpcSchema struct {
	files    *protoregistry.Files
	fileSet  *descriptorpb.FileDescriptorSet
	services []string
}

func newGRPCSchema(set *descriptorpb.FileDescriptorSet) (*grpcSchema, error) {
	schema, err := protoschema.New(set)
	if err != nil {
		return nil, fmt.Errorf("resolve gRPC schema: %w", err)
	}
	return &grpcSchema{files: schema.Files, fileSet: set, services: schema.Services}, nil
}

func loadGRPCProtoset(ctx context.Context, path string) (*grpcSchema, error) {
	file, err := contextio.OpenFile(ctx, func() (*os.File, error) { return os.Open(path) }) //nolint:gosec // user-selected descriptor path
	if err != nil {
		return nil, fmt.Errorf("open gRPC protoset %q: %w", path, err)
	}
	input, err := contextio.NewOwnedFileReader(ctx, file)
	if err != nil {
		return nil, fmt.Errorf("prepare gRPC protoset: %w", err)
	}
	set, readErr := protoschema.Read(input)
	if err := errors.Join(readErr, input.Close()); err != nil {
		return nil, fmt.Errorf("read gRPC protoset: %w", err)
	}
	return newGRPCSchema(set)
}

func (schema *grpcSchema) findMethod(selector string) (protoreflect.MethodDescriptor, error) {
	serviceName, methodName, _ := strings.Cut(selector, "/")
	descriptor, err := schema.files.FindDescriptorByName(protoreflect.FullName(serviceName))
	if err != nil {
		return nil, fmt.Errorf("find gRPC service %q: %w", serviceName, err)
	}
	service, ok := descriptor.(protoreflect.ServiceDescriptor)
	if !ok {
		return nil, fmt.Errorf("%w: gRPC symbol %q is not a service", errUnsupportedGRPC, serviceName)
	}
	method := service.Methods().ByName(protoreflect.Name(methodName))
	if method == nil {
		return nil, fmt.Errorf("%w: gRPC service %q has no method %q", errUnsupportedGRPC, serviceName, methodName)
	}
	return method, nil
}

type grpcDiscoverySelection struct {
	descriptor proto.Message
	values     []string
}

func (schema *grpcSchema) selectDiscovery(list, describe string) (grpcDiscoverySelection, error) {
	if list != "" {
		descriptor, err := schema.files.FindDescriptorByName(protoreflect.FullName(list))
		if err != nil {
			return grpcDiscoverySelection{}, fmt.Errorf("find gRPC service %q: %w", list, err)
		}
		service, ok := descriptor.(protoreflect.ServiceDescriptor)
		if !ok {
			return grpcDiscoverySelection{}, fmt.Errorf("%w: gRPC symbol %q is not a service", errUnsupportedGRPC, list)
		}
		methods := make([]string, service.Methods().Len())
		for index := range methods {
			methods[index] = string(service.Methods().Get(index).Name())
		}
		return grpcDiscoverySelection{values: methods}, nil
	}
	if describe != "" {
		descriptor, err := schema.files.FindDescriptorByName(protoreflect.FullName(describe))
		if err != nil {
			return grpcDiscoverySelection{}, fmt.Errorf("find gRPC symbol %q: %w", describe, err)
		}
		protoDescriptor, err := grpcDescriptorProto(descriptor)
		if err != nil {
			return grpcDiscoverySelection{}, err
		}
		return grpcDiscoverySelection{descriptor: protoDescriptor}, nil
	}
	// Reflected names are server-controlled and a text listing prints them bare.
	for _, service := range schema.services {
		if !protoreflect.FullName(service).IsValid() {
			return grpcDiscoverySelection{}, fmt.Errorf("%w: invalid service name %q", errInvalidReflection, service)
		}
	}
	return grpcDiscoverySelection{values: schema.services}, nil
}

func (schema *grpcSchema) template(selector string) ([]byte, error) {
	method, err := schema.findMethod(selector)
	if err != nil {
		return nil, err
	}
	if err := requireUnaryGRPCMethod(method, selector); err != nil {
		return nil, err
	}
	data, err := protoschema.TemplateJSON(method.Input(), true)
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

func (selection grpcDiscoverySelection) render(format string) ([]byte, error) {
	if selection.descriptor == nil {
		return grpcDiscoveryList(selection.values, format)
	}
	if format == grpcFormatJSON {
		data, err := (protojson.MarshalOptions{Multiline: true, Indent: "  "}).Marshal(selection.descriptor)
		if err != nil {
			return nil, fmt.Errorf("serialize gRPC descriptor JSON: %w", err)
		}
		return append(data, '\n'), nil
	}
	return []byte(prototext.Format(selection.descriptor)), nil
}

func grpcDescriptorProto(descriptor protoreflect.Descriptor) (proto.Message, error) {
	result, err := protoschema.DescriptorProto(descriptor)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errUnsupportedGRPC, err)
	}
	return result, nil
}

func grpcDiscoveryList(values []string, format string) ([]byte, error) {
	if format == grpcFormatJSON {
		data, err := json.Marshal(values)
		if err != nil {
			return nil, fmt.Errorf("serialize gRPC discovery JSON: %w", err)
		}
		return append(data, '\n'), nil
	}
	if len(values) == 0 {
		return []byte{}, nil
	}
	return []byte(strings.Join(values, "\n") + "\n"), nil
}

func grpcDiagnostics(options *grpcOptions, details grpcCallDetails) []byte {
	var output strings.Builder
	printer := textdisplay.New(&output, options.diagnosticPresentation)
	rpcStatus := details.status
	if rpcStatus == nil {
		rpcStatus = status.New(codes.OK, "")
	}
	line := "gRPC status: " + rpcStatus.Code().String()
	if rpcStatus.Message() != "" {
		line += ": " + formatGRPCStatusMessage(rpcStatus.Message())
	}
	role := textdisplay.Success
	if rpcStatus.Code() != codes.OK {
		role = textdisplay.Failure
	}
	output.WriteString(textdisplay.Style(line, role, options.diagnosticPresentation.Rich) + "\n")
	writeGRPCMetadataDiagnostics(printer, "Headers", details.header)
	writeGRPCMetadataDiagnostics(printer, "Trailers", details.trailer)
	if options.protoset != "" && details.peer.AuthInfo == nil {
		return []byte(output.String())
	}
	printer.Section("Transport")
	if options.plaintext {
		printer.Fields([]textdisplay.Field{{Label: "Protocol", Value: "plaintext"}})
		return []byte(output.String())
	}
	tlsState, ok := grpcTLSConnectionState(details.peer.AuthInfo)
	if !ok {
		printer.Fields([]textdisplay.Field{{Label: "TLS", Value: "details unavailable"}})
		return []byte(output.String())
	}
	printer.Fields([]textdisplay.Field{
		{Label: "Protocol", Value: "TLS"},
		{Label: "Version", Value: tls.VersionName(tlsState.Version)},
		{Label: "Cipher", Value: tls.CipherSuiteName(tlsState.CipherSuite)},
		{Label: "Server Name", Value: tlsState.ServerName},
		{Label: "Verified", Value: grpcVerifiedDiagnostic(&tlsState, options.tlsConfig)},
	})
	return []byte(output.String())
}

// styleGRPCText preserves protobuf syntax and framing; it styles field names only.
func styleGRPCText(data []byte, rich bool) []byte {
	if !rich {
		return data
	}
	lines := strings.Split(string(data), "\n")
	for index, line := range lines {
		trimmed := strings.TrimLeft(line, " \t")
		end := strings.IndexAny(trimmed, ": {<")
		if end < 0 {
			end = len(trimmed)
		}
		if end > 0 {
			lines[index] = line[:len(line)-len(trimmed)] + textdisplay.Style(trimmed[:end], textdisplay.Strong, true) + trimmed[end:]
		}
	}
	return []byte(strings.Join(lines, "\n"))
}

func formatGRPCStatusMessage(message string) string {
	const (
		dataPrefix               = "\ndata: "
		httpStatusMarker         = "unexpected HTTP status code received from server:"
		unexpectedContentType    = "transport: received unexpected content-type "
		missingHTTPContentType   = "malformed header: missing HTTP content-type"
		statusContinuationPrefix = "  | "
	)

	if data := strings.LastIndex(message, dataPrefix); data >= 0 {
		summary, quotedBody := message[:data], message[data+len(dataPrefix):]
		// grpc-go appends non-gRPC response bytes as a double-quoted %q diagnostic.
		doubleQuoted := len(quotedBody) >= 2 && quotedBody[0] == '"' && quotedBody[len(quotedBody)-1] == '"'
		knownContentTypeError := strings.Contains(summary, unexpectedContentType) ||
			strings.Contains(summary, missingHTTPContentType)
		knownSummary := strings.Contains(summary, httpStatusMarker) && knownContentTypeError
		if doubleQuoted && knownSummary {
			if body, err := strconv.Unquote(quotedBody); err == nil {
				message = summary + dataPrefix + body
			}
		}
	}
	return escapeGRPCStatusMessage(message, statusContinuationPrefix)
}

func escapeGRPCStatusMessage(message, continuationPrefix string) string {
	var escaped strings.Builder
	for offset := 0; offset < len(message); {
		if message[offset] == '\r' && offset+1 < len(message) && message[offset+1] == '\n' {
			escaped.WriteByte('\n')
			escaped.WriteString(continuationPrefix)
			offset += 2
			continue
		}
		if message[offset] == '\n' {
			escaped.WriteByte('\n')
			escaped.WriteString(continuationPrefix)
			offset++
			continue
		}
		char, size := utf8.DecodeRuneInString(message[offset:])
		if char == utf8.RuneError && size == 1 {
			const hex = "0123456789abcdef"
			escaped.WriteString(`\x`)
			escaped.WriteByte(hex[message[offset]>>4])
			escaped.WriteByte(hex[message[offset]&0x0f])
			offset++
			continue
		}
		if strconv.IsPrint(char) {
			escaped.WriteRune(char)
		} else {
			quoted := strconv.QuoteRune(char)
			escaped.WriteString(quoted[1 : len(quoted)-1])
		}
		offset += size
	}
	return escaped.String()
}

// grpcVerifiedDiagnostic explains a verification failure that an --insecure* flag tolerated.
func grpcVerifiedDiagnostic(state *tls.ConnectionState, config *tls.Config) string {
	chains, err := tlsconfig.VerifiedChains(state, config, "")
	if err != nil {
		return "false (" + err.Error() + ")"
	}
	return strconv.FormatBool(len(chains) != 0)
}

func grpcTLSConnectionState(authInfo credentials.AuthInfo) (tls.ConnectionState, bool) {
	switch info := authInfo.(type) {
	case credentials.TLSInfo:
		return info.State, true
	case *credentials.TLSInfo:
		return info.State, true
	default:
		return tls.ConnectionState{}, false
	}
}

func writeGRPCMetadataDiagnostics(printer *textdisplay.Printer, kind string, values metadata.MD) {
	if len(values) == 0 {
		return
	}
	printer.Section(kind)
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	fields := make([]textdisplay.Field, 0, len(keys))
	for _, key := range keys {
		for _, value := range values[key] {
			fields = append(fields, textdisplay.Field{Label: key, Value: value})
		}
	}
	printer.Fields(fields)
}

func writeGRPCDiagnostics(output io.Writer, options *grpcOptions, details grpcCallDetails) error {
	data := grpcDiagnostics(options, details)
	n, err := output.Write(data)
	if err == nil && n != len(data) {
		err = io.ErrShortWrite
	}
	if err != nil {
		return fmt.Errorf("write gRPC diagnostics: %w", err)
	}
	return nil
}

func grpcStatusError(operation string, err error) error {
	if rpcStatus, ok := status.FromError(err); ok {
		return &grpcStatusDiagnosticError{operation: operation, status: rpcStatus, cause: err}
	}
	return fmt.Errorf("%s: %w", operation, err)
}

// grpcContextFailure attributes an RPC failure to ctx once ctx has ended, so a
// server status that races the deadline, such as a late Canceled, cannot
// replace it. The RPC error stays in the chain.
func grpcContextFailure(ctx context.Context, err error, details *grpcCallDetails) error {
	if contextErr := ctx.Err(); contextErr != nil {
		details.status = status.FromContextError(contextErr)
		return errors.Join(contextErr, err)
	}
	return err
}

func grpcInvokeFailure(ctx context.Context, err error, details *grpcCallDetails) error {
	return grpcStatusError("invoke gRPC method", grpcContextFailure(ctx, err, details))
}

// Reflection implementations return serialized FileDescriptorProto values.
// The v1 request is attempted first and alpha is used only for Unimplemented.
func (a grpcAction) symbol() string {
	if a.mode == rpcmode.Invoke || a.mode == rpcmode.Template {
		symbol, _, _ := strings.Cut(a.Target, "/")
		return symbol
	}
	return a.Target
}

func reflectGRPCSchema(ctx context.Context, conn *grpc.ClientConn, symbol string) (*grpcSchema, grpcCallDetails, error) {
	set, services, details, err := reflectGRPCV1(ctx, conn, symbol)
	if status.Code(err) == codes.Unimplemented {
		set, services, details, err = reflectGRPCV1Alpha(ctx, conn, symbol)
	}
	if err != nil {
		err = grpcContextFailure(ctx, err, &details)
		return nil, details, err
	}
	schema, err := newGRPCSchema(set)
	if err != nil {
		return nil, details, err
	}
	if symbol == "" && len(services) != 0 {
		schema.services = services
		sort.Strings(schema.services)
	}
	return schema, details, nil
}

//nolint:dupl // v1 and v1alpha generated stream types cannot share a typed helper
func reflectGRPCV1(
	ctx context.Context,
	conn *grpc.ClientConn,
	symbol string,
) (*descriptorpb.FileDescriptorSet, []string, grpcCallDetails, error) {
	var remotePeer peer.Peer
	codec := newReflectionCodec()
	stream, err := reflectionv1.NewServerReflectionClient(conn).ServerReflectionInfo(
		ctx,
		grpc.ForceCodecV2(codec),
		grpc.MaxCallRecvMsgSize(grpcDescriptorBytes+grpcReflectionOverhead),
		grpc.Peer(&remotePeer),
	)
	if err != nil {
		return nil, nil, grpcCallDetails{peer: remotePeer, status: status.Convert(err)},
			fmt.Errorf("open gRPC reflection v1 stream: %w", err)
	}
	request := &reflectionv1.ServerReflectionRequest{}
	if symbol == "" {
		request.MessageRequest = &reflectionv1.ServerReflectionRequest_ListServices{ListServices: ""}
	} else {
		request.MessageRequest = &reflectionv1.ServerReflectionRequest_FileContainingSymbol{FileContainingSymbol: symbol}
	}
	sendErr := stream.Send(request)
	if sendErr != nil && !errors.Is(sendErr, io.EOF) {
		return nil, nil, grpcCallDetails{peer: remotePeer, status: status.Convert(sendErr)},
			fmt.Errorf("send gRPC reflection v1 request: %w", sendErr)
	}
	if sendErr == nil {
		if err := stream.CloseSend(); err != nil {
			return nil, nil, grpcCallDetails{peer: remotePeer, status: status.Convert(err)},
				fmt.Errorf("close gRPC reflection v1 request stream: %w", err)
		}
	}
	response, err := stream.Recv()
	details := grpcReflectionDetails(stream.Header, stream.Trailer, remotePeer, err)
	if codec.limitErr != nil {
		return nil, nil, details, codec.limitErr
	}
	if err != nil {
		return nil, nil, details, fmt.Errorf("receive gRPC reflection v1 response: %w", err)
	}
	if response.GetErrorResponse() != nil {
		err := grpcReflectionError(response.GetErrorResponse().GetErrorCode(), response.GetErrorResponse().GetErrorMessage())
		details.status = status.Convert(err)
		return nil, nil, details, err
	}
	if symbol == "" {
		list := response.GetListServicesResponse()
		if list == nil {
			return nil, nil, details, fmt.Errorf("%w: expected a service list", errInvalidReflection)
		}
		services := make([]string, 0, len(list.GetService()))
		for _, service := range list.GetService() {
			services = append(services, service.GetName())
		}
		return &descriptorpb.FileDescriptorSet{}, services, details, nil
	}
	files := response.GetFileDescriptorResponse()
	if files == nil {
		return nil, nil, details, fmt.Errorf("%w: expected file descriptors", errInvalidReflection)
	}
	set, err := decodeGRPCDescriptors(files.GetFileDescriptorProto())
	return set, nil, details, err
}

//nolint:dupl,staticcheck // compatibility fallback intentionally uses the deprecated official v1alpha protocol
func reflectGRPCV1Alpha(
	ctx context.Context,
	conn *grpc.ClientConn,
	symbol string,
) (*descriptorpb.FileDescriptorSet, []string, grpcCallDetails, error) {
	var remotePeer peer.Peer
	codec := newReflectionCodec()
	stream, err := reflectionv1alpha.NewServerReflectionClient(conn).ServerReflectionInfo(
		ctx,
		grpc.ForceCodecV2(codec),
		grpc.MaxCallRecvMsgSize(grpcDescriptorBytes+grpcReflectionOverhead),
		grpc.Peer(&remotePeer),
	)
	if err != nil {
		return nil, nil, grpcCallDetails{peer: remotePeer, status: status.Convert(err)},
			fmt.Errorf("open gRPC reflection v1alpha stream: %w", err)
	}
	request := &reflectionv1alpha.ServerReflectionRequest{}
	if symbol == "" {
		request.MessageRequest = &reflectionv1alpha.ServerReflectionRequest_ListServices{ListServices: ""}
	} else {
		request.MessageRequest = &reflectionv1alpha.ServerReflectionRequest_FileContainingSymbol{FileContainingSymbol: symbol}
	}
	sendErr := stream.Send(request)
	if sendErr != nil && !errors.Is(sendErr, io.EOF) {
		return nil, nil, grpcCallDetails{peer: remotePeer, status: status.Convert(sendErr)},
			fmt.Errorf("send gRPC reflection v1alpha request: %w", sendErr)
	}
	if sendErr == nil {
		if err := stream.CloseSend(); err != nil {
			return nil, nil, grpcCallDetails{peer: remotePeer, status: status.Convert(err)},
				fmt.Errorf("close gRPC reflection v1alpha request stream: %w", err)
		}
	}
	response, err := stream.Recv()
	details := grpcReflectionDetails(stream.Header, stream.Trailer, remotePeer, err)
	if codec.limitErr != nil {
		return nil, nil, details, codec.limitErr
	}
	if err != nil {
		return nil, nil, details, fmt.Errorf("receive gRPC reflection v1alpha response: %w", err)
	}
	if response.GetErrorResponse() != nil {
		err := grpcReflectionError(response.GetErrorResponse().GetErrorCode(), response.GetErrorResponse().GetErrorMessage())
		details.status = status.Convert(err)
		return nil, nil, details, err
	}
	if symbol == "" {
		list := response.GetListServicesResponse()
		if list == nil {
			return nil, nil, details, fmt.Errorf("%w: expected a service list", errInvalidReflection)
		}
		services := make([]string, 0, len(list.GetService()))
		for _, service := range list.GetService() {
			services = append(services, service.GetName())
		}
		return &descriptorpb.FileDescriptorSet{}, services, details, nil
	}
	files := response.GetFileDescriptorResponse()
	if files == nil {
		return nil, nil, details, fmt.Errorf("%w: expected file descriptors", errInvalidReflection)
	}
	set, err := decodeGRPCDescriptors(files.GetFileDescriptorProto())
	return set, nil, details, err
}

func grpcReflectionDetails(
	header func() (metadata.MD, error),
	trailer func() metadata.MD,
	remotePeer peer.Peer,
	err error,
) grpcCallDetails {
	responseHeader, headerErr := header()
	if headerErr != nil {
		responseHeader = nil
	}
	details := grpcCallDetails{
		header: responseHeader,
		peer:   remotePeer,
		status: status.Convert(err),
	}
	if err != nil {
		details.trailer = trailer()
	}
	return details
}

func grpcReflectionError(code int32, message string) error {
	if code < int32(codes.OK) || code > int32(codes.Unauthenticated) {
		return fmt.Errorf("gRPC reflection status: %w", status.Error(codes.Unknown, message))
	}
	return fmt.Errorf(
		"gRPC reflection status: %w",
		status.Error(codes.Code(code), message),
	)
}

func decodeGRPCDescriptors(values [][]byte) (*descriptorpb.FileDescriptorSet, error) {
	set := &descriptorpb.FileDescriptorSet{File: make([]*descriptorpb.FileDescriptorProto, 0, len(values))}
	for _, value := range values {
		file := &descriptorpb.FileDescriptorProto{}
		if err := proto.Unmarshal(value, file); err != nil {
			return nil, fmt.Errorf("parse reflected gRPC descriptor: %w", err)
		}
		set.File = append(set.File, file)
	}
	return set, nil
}
