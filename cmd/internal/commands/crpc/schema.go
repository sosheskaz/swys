package crpc

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"

	"connectrpc.com/connect/v2"
	"github.com/spf13/cobra"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/encoding/prototext"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/dynamicpb"

	"github.com/sosheskaz/swys/cmd/internal/cli/commandio"
	"github.com/sosheskaz/swys/cmd/internal/cli/rpcmode"
	"github.com/sosheskaz/swys/internal/connectrpc"
	"github.com/sosheskaz/swys/internal/contextio"
	"github.com/sosheskaz/swys/internal/protoschema"
)

type targetSelection struct {
	base     *url.URL
	endpoint connectrpc.Endpoint
	name     string
	mode     rpcmode.Mode
}

// Only the diagnostic depends on spelling. Argument roles are always
// determined by the flags and positional count, even for a bare hostname.
func discoveryError(cmd *cobra.Command, args []string, err error) error {
	if len(args) == 0 || cmd.Flags().Changed(flagProtoset) {
		return err
	}
	mode, modeErr := rpcmode.Selected(cmd.Flags(), ErrInvalidFlags)
	if modeErr != nil || !mode.Discovery() {
		return err
	}
	if !protoreflect.FullName(args[0]).IsValid() && !connectrpc.ValidMethod(args[0]) {
		return err
	}
	argument := "the argument"
	if len(args) > 1 {
		argument = "the first argument"
	}
	return fmt.Errorf("%w (SwYS read %s as the URL. For discovery, provide a URL or --protoset. Put the URL before the target)", err, argument)
}

func selectTarget(cmd *cobra.Command, args []string) (targetSelection, error) {
	mode, err := rpcmode.Selected(cmd.Flags(), ErrInvalidFlags)
	if err != nil {
		return targetSelection{}, err
	}
	offline := cmd.Flags().Changed(flagProtoset)
	pos := rpcmode.Args(args, mode, offline)
	if !pos.HasEndpoint && !offline {
		return targetSelection{}, fmt.Errorf("%w: provide a URL, or --protoset for offline discovery", ErrInvalidFlags)
	}
	// Only a remote template may take its method from the URL.
	if mode == rpcmode.Template && pos.HasEndpoint && !pos.HasTarget {
		return procedureTarget(pos, mode)
	}
	name, err := rpcmode.Target(mode, pos.Target, pos.HasTarget, ErrInvalidFlags)
	if err != nil {
		return targetSelection{}, err
	}
	if !pos.HasEndpoint {
		if mode == rpcmode.Template && !connectrpc.ValidMethod(name) {
			return targetSelection{}, fmt.Errorf("%w: with --protoset and --template, pass SERVICE/METHOD as the argument", ErrInvalidFlags)
		}
		if mode == rpcmode.Invoke {
			mode = rpcmode.List
		}
		return targetSelection{mode: mode, name: strings.TrimPrefix(name, "/")}, nil
	}
	return remoteTarget(pos, mode, name)
}

func remoteTarget(pos rpcmode.Positionals, mode rpcmode.Mode, name string) (targetSelection, error) {
	if mode == rpcmode.Template || (mode == rpcmode.Invoke && pos.HasTarget) {
		return procedureTarget(pos, mode)
	}
	base, err := connectrpc.ParseBase(pos.Endpoint)
	if err != nil {
		return targetSelection{}, err
	}
	if mode == rpcmode.Invoke {
		if base.Path != "" && !strings.HasSuffix(base.EscapedPath(), "/") {
			return procedureTarget(pos, mode)
		}
		mode = rpcmode.List
	}
	return targetSelection{base: base, mode: mode, name: name}, nil
}

func procedureTarget(pos rpcmode.Positionals, mode rpcmode.Mode) (targetSelection, error) {
	endpoint, err := connectrpc.ParseEndpoint(pos.Endpoint, pos.Target)
	if err != nil {
		return targetSelection{}, err
	}
	return targetSelection{endpoint: endpoint, base: endpoint.BaseURL(), mode: mode, name: strings.TrimPrefix(endpoint.Procedure, "/")}, nil
}

var invocationOnlyFlags = []string{flagData, flagInput, flagInputEncoding, flagStdin, flagStream, flagWait, flagTimeout, flagMaxMessageSize}

func validateSchemaOptions(cmd *cobra.Command, settings *options) error {
	if settings.protoset != "" && settings.reflectSchema {
		return fmt.Errorf("%w: --protoset and --reflect are mutually exclusive", ErrInvalidFlags)
	}
	if cmd.Flags().Changed(flagProtoset) && (settings.protoset == "" || settings.protoset == "-") {
		return fmt.Errorf("%w: --protoset requires a file path", ErrInvalidFlags)
	}
	if settings.mode.Discovery() {
		for _, name := range invocationOnlyFlags {
			if cmd.Flags().Changed(name) {
				return fmt.Errorf("%w: --%s applies only to invocation", ErrInvalidFlags, name)
			}
		}
	}
	return nil
}

func loadSchema(
	cmd *cobra.Command, settings *options, target targetSelection, connection connectrpc.Options, headers *connect.Header,
) (*protoschema.Schema, error) {
	if settings.protoset != "" {
		return loadProtoset(cmd, settings.protoset)
	}
	if !settings.reflectSchema && !target.mode.Discovery() {
		return nil, nil //nolint:nilnil // no explicit schema source means schema-free invocation
	}
	symbol := target.name
	if target.mode == rpcmode.Template || target.mode == rpcmode.Invoke {
		symbol, _, _ = strings.Cut(target.name, "/")
	}
	ctx, cancel := commandio.NetworkSetupContext(cmd.Context(), settings.reflectionTimeout)
	defer cancel()
	ctx, call := callContext(ctx, headers)
	schema, err := connectrpc.Reflect(ctx, target.base, connection, symbol)
	if settings.verbose {
		err = errors.Join(err, writeDiagnostics(ctx, cmd.ErrOrStderr(), "Connect reflection", call, err, settings.tlsConfig))
	}
	if errors.Is(err, connectrpc.ErrReflectionProtocol) {
		return nil, fmt.Errorf("discover Connect schema: %w (use swys grpc for gRPC-only servers)", safeError(err))
	}
	if err != nil {
		return nil, fmt.Errorf("discover Connect schema: %w", safeError(err))
	}
	return schema, nil
}

func loadProtoset(cmd *cobra.Command, path string) (*protoschema.Schema, error) {
	file, err := contextio.OpenFile(cmd.Context(), func() (*os.File, error) { return os.Open(path) }) //nolint:gosec // user-selected descriptor path
	if err != nil {
		return nil, fmt.Errorf("open protoset: %w", err)
	}
	input, err := contextio.NewOwnedFileReader(cmd.Context(), file)
	if err != nil {
		return nil, fmt.Errorf("prepare protoset: %w", err)
	}
	set, readErr := protoschema.Read(input)
	if err := errors.Join(readErr, input.Close()); err != nil {
		return nil, err
	}
	return protoschema.New(set)
}

func resolveMethod(
	cmd *cobra.Command, settings *options, schema *protoschema.Schema, selector string, requested connect.StreamType,
) (protoreflect.MethodDescriptor, connect.StreamType, error) {
	if schema == nil {
		return nil, requested, nil
	}
	method, err := schema.Method(selector)
	if err != nil {
		return nil, 0, err
	}
	kind := connect.StreamTypeUnary
	if method.IsStreamingClient() {
		kind |= connect.StreamTypeClient
	}
	if method.IsStreamingServer() {
		kind |= connect.StreamTypeServer
	}
	if cmd.Flags().Changed(flagStream) && requested != kind {
		return nil, 0, fmt.Errorf("%w: --stream %s conflicts with the method's %s cardinality", ErrInvalidFlags, settings.stream, streamName(kind))
	}
	return method, kind, nil
}

func streamName(kind connect.StreamType) string {
	switch kind {
	case connect.StreamTypeClient:
		return streamClient
	case connect.StreamTypeServer:
		return streamServer
	case connect.StreamTypeBidi:
		return streamBidi
	case connect.StreamTypeUnary:
		return streamUnary
	default:
		return "unknown"
	}
}

func validateMessage(data []byte, method protoreflect.MethodDescriptor, schema *protoschema.Schema) (jsontext.Value, error) {
	value, err := connectrpc.ParseJSON(data)
	if err != nil {
		return nil, err
	}
	if method != nil {
		message := dynamicpb.NewMessage(method.Input())
		if err := (protojson.UnmarshalOptions{Resolver: dynamicpb.NewTypes(schema.Files)}).Unmarshal(data, message); err != nil {
			return nil, fmt.Errorf("validate request for %s: %w", method.FullName(), err)
		}
	}
	return value, nil
}

func renderDiscovery(schema *protoschema.Schema, settings *options, target targetSelection) ([]byte, error) {
	if target.mode == rpcmode.Template {
		return renderTemplate(schema, target.name, settings.format)
	}
	if target.mode == rpcmode.Describe {
		return renderDescriptor(schema, target.name, settings.format)
	}
	values, err := discoveryValues(schema, target.name)
	if err != nil {
		return nil, err
	}
	if settings.format == formatJSON {
		data, err := json.Marshal(values)
		if err != nil {
			return nil, fmt.Errorf("format discovery JSON: %w", err)
		}
		return append(data, '\n'), nil
	}
	if len(values) == 0 {
		return []byte{}, nil
	}
	return []byte(strings.Join(values, "\n") + "\n"), nil
}

func discoveryValues(schema *protoschema.Schema, list string) ([]string, error) {
	if list == "" {
		return schema.Services, nil
	}
	descriptor, err := schema.Files.FindDescriptorByName(protoreflect.FullName(list))
	if err != nil {
		return nil, fmt.Errorf("find service %q: %w", list, err)
	}
	service, ok := descriptor.(protoreflect.ServiceDescriptor)
	if !ok {
		return nil, fmt.Errorf("%w: %q is not a service", protoschema.ErrSymbol, list)
	}
	values := make([]string, service.Methods().Len())
	for i := range values {
		values[i] = string(service.Methods().Get(i).Name())
	}
	return values, nil
}

func renderDescriptor(schema *protoschema.Schema, symbol, format string) ([]byte, error) {
	descriptor, err := schema.Files.FindDescriptorByName(protoreflect.FullName(symbol))
	if err != nil {
		return nil, fmt.Errorf("find protobuf symbol %q: %w", symbol, err)
	}
	message, err := protoschema.DescriptorProto(descriptor)
	if err != nil {
		return nil, err
	}
	if format == formatJSON {
		data, err := (protojson.MarshalOptions{Multiline: true, Indent: "  "}).Marshal(message)
		if err != nil {
			return nil, fmt.Errorf("format descriptor JSON: %w", err)
		}
		return append(data, '\n'), nil
	}
	return []byte(prototext.Format(message)), nil
}

func renderTemplate(schema *protoschema.Schema, selector, format string) ([]byte, error) {
	method, err := schema.Method(selector)
	if err != nil {
		return nil, err
	}
	data, err := protoschema.TemplateJSON(method.Input(), format != formatJSONL)
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}
