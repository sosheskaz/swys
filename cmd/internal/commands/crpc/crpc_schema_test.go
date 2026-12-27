package crpc_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"connectrpc.com/connect/v2"
	"connectrpc.com/connect/v2/connecthttp"
	"connectrpc.com/grpcreflect/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/reflection"
	reflectionv1 "google.golang.org/grpc/reflection/grpc_reflection_v1"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/encoding/prototext"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/types/descriptorpb"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/structpb"

	"github.com/sosheskaz/swys/cmd/internal/testcmd"
	"github.com/sosheskaz/swys/internal/connectrpc"
)

func TestCRPCSchemaInfersStreamingAndRejectsInvalidRequests(t *testing.T) {
	t.Parallel()
	path := writeProtoset(t, schemaSet(true))
	server := streamingServer(t, "server", false)
	output, _, err := run(t, nil, "crpc", server.URL+echoMethod, "--protoset", path, "-d", `{"text":"hello"}`)
	require.NoError(t, err)
	assert.Len(t, strings.Split(strings.TrimSpace(output), "\n"), 2)
	for _, extra := range [][]string{{"--stream", "unary"}, {"--format", "json"}, {"-d", `{"unknown":true}`}} {
		args := append([]string{"crpc", server.URL + echoMethod, "--protoset", path}, extra...)
		_, _, err := run(t, nil, args...)
		require.Error(t, err)
	}
}

func TestCRPCDiscoveryOutputEscapesTerminalControls(t *testing.T) {
	t.Parallel()
	// Raw C1 and bidi controls, one directly after a backslash that the
	// serializer escapes.
	const controls = "\xc2\x80\xc2\x85\xc2\x9b31m\xc2\x9f\\\xd8\x9c" +
		"\xe2\x80\x8e\xe2\x80\x8f\xe2\x80\xaa\xe2\x80\xae\xe2\x81\xa6\xe2\x81\xa9"
	set := schemaSet(false)
	set.File[0].MessageType[0].Field[0].JsonName = new(controls)
	path := writeProtoset(t, set)
	describe := []string{"crpc", "--protoset", path, "--describe", "example.v1.Request.text"}
	template := []string{"crpc", "--protoset", path, "--template", "example.v1.EchoService/Echo"}
	complete := []string{"__complete", "crpc", "http://127.0.0.1:1" + echoMethod, "--protoset", path, "--data", ""}
	jsonName := func(unmarshal func([]byte, proto.Message) error) func([]byte) (string, error) {
		return func(output []byte) (string, error) {
			var field descriptorpb.FieldDescriptorProto
			err := unmarshal(output, &field)
			return field.GetJsonName(), err
		}
	}
	templateKeys := func(output []byte) (string, error) {
		var request map[string]string
		err := json.Unmarshal(output, &request)
		return strings.Join(slices.Collect(maps.Keys(request)), ","), err
	}
	for _, test := range []struct {
		decode func([]byte) (string, error)
		name   string
		args   []string
	}{
		{name: "describe text", args: describe, decode: jsonName(prototext.Unmarshal)},
		{name: "describe json", args: slices.Concat(describe, []string{"--format", "json"}), decode: jsonName(protojson.Unmarshal)},
		{name: "template json", args: template, decode: templateKeys},
		{name: "template jsonl", args: slices.Concat(template, []string{"--format", "jsonl"}), decode: templateKeys},
		{name: "data completion", args: complete, decode: func(output []byte) (string, error) {
			// Any other completion output leaves trailing text that fails decoding.
			return templateKeys(bytes.TrimSuffix(output, []byte("\texample.v1.Request\n:4\n")))
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			output, _, err := run(t, nil, test.args...)
			require.NoError(t, err)
			testcmd.AssertNoRawTerminalControls(t, output)
			got, err := test.decode([]byte(output))
			require.NoError(t, err, "decode %q", output)
			assert.Equal(t, controls, got)
		})
	}
}

func schemaSet(streaming bool) *descriptorpb.FileDescriptorSet {
	return &descriptorpb.FileDescriptorSet{File: []*descriptorpb.FileDescriptorProto{{
		Name: new("echo.proto"), Package: new("example.v1"), Syntax: new("proto3"),
		MessageType: []*descriptorpb.DescriptorProto{{
			Name: new("Request"), Field: []*descriptorpb.FieldDescriptorProto{{
				Name: new("text"), Number: new(int32(1)), Type: descriptorpb.FieldDescriptorProto_TYPE_STRING.Enum(),
			}},
		}},
		Service: []*descriptorpb.ServiceDescriptorProto{{
			Name: new("EchoService"), Method: []*descriptorpb.MethodDescriptorProto{{
				Name: new("Echo"), InputType: new(".example.v1.Request"), OutputType: new(".example.v1.Request"),
				ServerStreaming: new(streaming),
			}},
		}},
	}}}
}

// anySchemaSet adds a google.protobuf.Any field, which imports a second file.
func anySchemaSet() *descriptorpb.FileDescriptorSet {
	set := schemaSet(false)
	set.File[0].Dependency = []string{"google/protobuf/any.proto"}
	set.File[0].MessageType[0].Field = append(set.File[0].MessageType[0].Field, &descriptorpb.FieldDescriptorProto{
		Name: new("payload"), Number: new(int32(2)), Type: descriptorpb.FieldDescriptorProto_TYPE_MESSAGE.Enum(), TypeName: new(".google.protobuf.Any"),
	})
	set.File = append(set.File, protodesc.ToFileDescriptorProto(anypb.File_google_protobuf_any_proto))
	return set
}

func writeProtoset(t *testing.T, set *descriptorpb.FileDescriptorSet) string {
	t.Helper()
	data, err := proto.Marshal(set)
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), "schema.protoset")
	require.NoError(t, os.WriteFile(path, data, 0o600))
	return path
}

func schemaServer(
	t *testing.T, set *descriptorpb.FileDescriptorSet, prefix string, interceptors ...connect.ServerInterceptor,
) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	handler, methods := schemaHandler(t, set, prefix, interceptors...)
	return startSchemaServer(t, handler), methods
}

func schemaHandler(
	t *testing.T, set *descriptorpb.FileDescriptorSet, prefix string, interceptors ...connect.ServerInterceptor,
) (http.Handler, *atomic.Int32) {
	t.Helper()
	files, err := protodesc.NewFiles(set)
	require.NoError(t, err)
	methods := &atomic.Int32{}
	service := connect.NewServer(interceptors...)
	service.Register(connect.Method{
		Spec: connect.Spec{Procedure: echoMethod},
		Handler: func(_ context.Context, _ connect.Spec, stream connect.ServerStream) error {
			methods.Add(1)
			var request structpb.Struct
			if err := stream.Receive(&request); err != nil {
				return fmt.Errorf("fixture receive: %w", err)
			}
			return stream.Send(&request)
		},
	})
	grpcreflect.Register(service, grpcreflect.WithDescriptorResolver(files),
		grpcreflect.WithNamer(grpcreflect.NamerFunc(func() []string { return []string{"example.v1.EchoService"} })))
	mux := http.NewServeMux()
	connecthttp.Mount(mux, service)
	var handler http.Handler = mux
	if prefix != "" {
		handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			assert.True(t, strings.HasPrefix(r.RequestURI, "/rpc%2Ftenant/"), "escaped route was changed: %s", r.RequestURI)
			r.URL.Path = strings.TrimPrefix(r.URL.Path, prefix)
			r.URL.RawPath = ""
			mux.ServeHTTP(w, r)
		})
	}
	return handler, methods
}

func startSchemaServer(t *testing.T, handler http.Handler) *httptest.Server {
	t.Helper()
	server := httptest.NewUnstartedServer(handler)
	server.Config.Protocols = new(http.Protocols)
	server.Config.Protocols.SetHTTP1(true)
	server.Config.Protocols.SetUnencryptedHTTP2(true)
	server.Start()
	t.Cleanup(server.Close)
	return server
}

func TestCRPCReflectionVersionFallbackAndScope(t *testing.T) {
	t.Parallel()
	for _, code := range []connect.Code{0, connect.CodeUnimplemented, connect.CodePermissionDenied} {
		t.Run(code.String(), func(t *testing.T) {
			t.Parallel()
			var v1, alpha atomic.Int32
			server, methods := schemaServer(t, schemaSet(false), "/rpc/tenant", func(next connect.ServerFunc) connect.ServerFunc {
				return func(ctx context.Context, spec connect.Spec, stream connect.ServerStream) error {
					call, _ := connect.CallInfoForServerContext(ctx)
					assert.Equal(t, "fixture", call.RequestHeader().Get("X-Auth"))
					assert.Equal(t, "connect", call.Protocol, "reflection uses the Connect protocol like application calls")
					if strings.HasPrefix(spec.Procedure, "/grpc.reflection.v1.") {
						v1.Add(1)
						if code != 0 {
							return connect.NewError(code, "fixture reflection status")
						}
					}
					if strings.HasPrefix(spec.Procedure, "/grpc.reflection.v1alpha.") {
						alpha.Add(1)
					}
					call.ResponseTrailer().Set("Fixture-Trailer", "complete")
					return next(ctx, spec, stream)
				}
			})
			output, diagnostics, err := run(t, nil, "crpc", server.URL+"/rpc%2Ftenant/", "--list", "example.v1.EchoService", "-H", "X-Auth: fixture", "-v")
			assert.EqualValues(t, 0, methods.Load())
			assert.EqualValues(t, 1, v1.Load())
			if code == connect.CodePermissionDenied {
				require.Error(t, err)
				assert.Equal(t, connect.CodePermissionDenied, connect.CodeOf(err))
				assert.Zero(t, alpha.Load(), "only Unimplemented can fall back")
				return
			}
			require.NoError(t, err)
			assert.Equal(t, "Echo\n", output)
			assert.Contains(t, diagnostics, "complete")
			if code == connect.CodeUnimplemented {
				assert.EqualValues(t, 1, alpha.Load())
			} else {
				assert.Zero(t, alpha.Load())
			}
		})
	}
}

func TestCRPCReflectionInBandVersionFallback(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name      string
		v1, alpha connect.Code
		wantAlpha int32
		wantCode  connect.Code
	}{
		{name: "v1alpha succeeds", v1: connect.CodeUnimplemented, wantAlpha: 1},
		{name: "both unavailable", v1: connect.CodeUnimplemented, alpha: connect.CodeUnimplemented, wantAlpha: 1, wantCode: connect.CodeUnimplemented},
		{name: "service denies request", v1: connect.CodePermissionDenied, wantCode: connect.CodePermissionDenied},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			var v1, alpha atomic.Int32
			server, _ := schemaServer(t, schemaSet(false), "", func(next connect.ServerFunc) connect.ServerFunc {
				return func(ctx context.Context, spec connect.Spec, stream connect.ServerStream) error {
					code := test.v1
					if strings.HasPrefix(spec.Procedure, "/grpc.reflection.v1alpha.") {
						alpha.Add(1)
						code = test.alpha
					} else {
						v1.Add(1)
					}
					if code == 0 {
						return next(ctx, spec, stream)
					}
					if err := stream.Receive(new(reflectionv1.ServerReflectionRequest)); err != nil {
						return fmt.Errorf("receive reflection request: %w", err)
					}
					return stream.Send(&reflectionv1.ServerReflectionResponse{
						MessageResponse: &reflectionv1.ServerReflectionResponse_ErrorResponse{
							ErrorResponse: &reflectionv1.ErrorResponse{ErrorCode: int32(code), ErrorMessage: "version fixture"},
						},
					})
				}
			})
			output, _, err := run(t, nil, "crpc", server.URL)
			if test.wantCode == 0 {
				require.NoError(t, err)
				assert.Equal(t, "example.v1.EchoService\n", output)
			} else {
				require.Error(t, err)
				assert.Equal(t, test.wantCode, connect.CodeOf(err))
				assert.Empty(t, output)
			}
			assert.EqualValues(t, 1, v1.Load())
			assert.Equal(t, test.wantAlpha, alpha.Load())
		})
	}
}

func TestCRPCExplicitSchemaFailurePreservesOutput(t *testing.T) {
	t.Parallel()
	server, calls := schemaServer(t, schemaSet(false), "")
	path := writeProtoset(t, schemaSet(false))
	malformed := schemaSet(false)
	malformed.File[0].MessageType[0].Field[0].Type = descriptorpb.FieldDescriptorProto_TYPE_MESSAGE.Enum()
	malformed.File[0].MessageType[0].Field[0].TypeName = new(".google.protobuf.Value")
	malformed.File[0].Dependency = []string{"value.proto"}
	malformed.File = append(malformed.File, &descriptorpb.FileDescriptorProto{
		Name: new("value.proto"), Package: new("google.protobuf"), Syntax: new("proto3"),
		MessageType: []*descriptorpb.DescriptorProto{{Name: new("Value")}},
	})
	malformedPath := writeProtoset(t, malformed)
	output := filepath.Join(t.TempDir(), "response.json")
	require.NoError(t, os.WriteFile(output, []byte("keep"), 0o600))
	for _, flags := range [][]string{
		{"--protoset", path, "-d", `{"unknown":true}`},
		{"--protoset", path, "--stream", "bidi", "-d", `{}`},
		{"--protoset", path, "--reflect"},
		{"--protoset", malformedPath, "-d", `{"text":"value"}`},
		{"--protoset", filepath.Join(t.TempDir(), "absent")},
	} {
		_, _, err := run(t, nil, append([]string{"crpc", server.URL + echoMethod, "-o", output}, flags...)...)
		require.Error(t, err)
		data, err := os.ReadFile(output)
		require.NoError(t, err)
		assert.Equal(t, "keep", string(data))
	}
	assert.Zero(t, calls.Load())
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	_, _, err = run(t, nil, "crpc", "--protoset", path, "-o", path)
	require.Error(t, err)
	after, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, data, after)
}

func TestCRPCSchemaLimitIsIndependentOfMessageLimit(t *testing.T) {
	t.Parallel()
	server, _ := schemaServer(t, schemaSet(false), "")
	output, _, err := run(t, nil, "crpc", server.URL+echoMethod, "--reflect", "--max-message-size", "32", "-d", `{"text":"hello"}`)
	require.NoError(t, err)
	assert.JSONEq(t, `{"text":"hello"}`, output)
}

func TestCRPCInvalidStreamDoesNotCallReflection(t *testing.T) {
	t.Parallel()
	var calls atomic.Int32
	server, _ := schemaServer(t, schemaSet(false), "", func(next connect.ServerFunc) connect.ServerFunc {
		return func(ctx context.Context, spec connect.Spec, stream connect.ServerStream) error {
			calls.Add(1)
			return next(ctx, spec, stream)
		}
	})
	_, _, err := run(t, &unexpectedInput{t: t}, "crpc", server.URL+echoMethod,
		"--reflect", "--stream", "invalid", "--stdin", "never")
	require.ErrorContains(t, err, "--stream must be")
	assert.Zero(t, calls.Load(), "invalid local flags must be rejected before reflection")
}

func TestCRPCReflectionTimeoutIncludesFinalStatus(t *testing.T) {
	t.Parallel()
	server, _ := schemaServer(t, schemaSet(false), "", func(next connect.ServerFunc) connect.ServerFunc {
		return func(ctx context.Context, spec connect.Spec, stream connect.ServerStream) error {
			if err := next(ctx, spec, stream); err != nil {
				return err
			}
			<-ctx.Done()
			return ctx.Err()
		}
	})
	output, _, err := run(t, nil, "crpc", server.URL, "--reflection-timeout", "50ms")
	require.Error(t, err)
	assert.Equal(t, connect.CodeDeadlineExceeded, connect.CodeOf(err))
	assert.Empty(t, output, "successful lookup must still finish the reflection stream")
}

func TestCRPCReflectionRejectsAnExtraReplyAfterTheServiceList(t *testing.T) {
	t.Parallel()
	server, _ := schemaServer(t, schemaSet(false), "", func(next connect.ServerFunc) connect.ServerFunc {
		return func(ctx context.Context, spec connect.Spec, stream connect.ServerStream) error {
			if err := next(ctx, spec, stream); err != nil {
				return err
			}
			return stream.Send(&reflectionv1.ServerReflectionResponse{
				MessageResponse: &reflectionv1.ServerReflectionResponse_ErrorResponse{
					ErrorResponse: &reflectionv1.ErrorResponse{ErrorCode: int32(connect.CodeUnimplemented)},
				},
			})
		}
	})
	output, _, err := run(t, nil, "crpc", server.URL)
	require.ErrorContains(t, err, "unexpected response message")
	assert.Empty(t, output)
}

func TestCRPCReflectionEndsEachRequestBeforeAwaitingItsResponse(t *testing.T) {
	t.Parallel()
	var omitted atomic.Int32
	handler, calls := schemaHandler(t, anySchemaSet(), "", func(next connect.ServerFunc) connect.ServerFunc {
		return func(ctx context.Context, spec connect.Spec, stream connect.ServerStream) error {
			return next(ctx, spec, requestedFileOnly{ServerStream: stream, omitted: &omitted})
		}
	})
	// Some gateways forward a request only after its body ends.
	server := startSchemaServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		handler.ServeHTTP(w, r)
	}))
	for _, test := range []struct {
		want string
		args []string
	}{
		{"example.v1.EchoService\n", []string{"crpc", "--reflection-timeout", "2s", server.URL}},
		{"Echo\n", []string{"crpc", "--reflection-timeout", "2s", server.URL, "--list", "example.v1.EchoService"}},
		{`".google.protobuf.Any"`, []string{"crpc", "--reflection-timeout", "2s", server.URL, "--describe", "example.v1.Request", "--format", "json"}},
		{"example.v1.EchoService/Echo\t", []string{"__complete", "crpc", "--reflection-timeout", "2s", server.URL, "example.v1.EchoService/E"}},
	} {
		output, _, err := run(t, nil, test.args...)
		require.NoError(t, err)
		assert.Contains(t, output, test.want)
	}
	assert.Zero(t, calls.Load())
	assert.Positive(t, omitted.Load(), "the client must fetch imports the server omitted")
}

// requestedFileOnly omits imports from reflection replies, as servers may for
// files they consider already sent.
type requestedFileOnly struct {
	connect.ServerStream
	omitted *atomic.Int32
}

func (stream requestedFileOnly) Send(message any) error {
	if response, ok := message.(proto.Message); ok {
		reply := response.ProtoReflect()
		if field := reply.Descriptor().Fields().ByName("file_descriptor_response"); field != nil && reply.Has(field) {
			files := reply.Mutable(field).Message()
			if list := files.Mutable(files.Descriptor().Fields().ByName("file_descriptor_proto")).List(); list.Len() > 1 {
				list.Truncate(1)
				stream.omitted.Add(1)
			}
		}
	}
	if err := stream.ServerStream.Send(message); err != nil {
		return fmt.Errorf("fixture send: %w", err)
	}
	return nil
}

func TestCRPCPointsGRPCOnlyReflectionToGRPCCommand(t *testing.T) {
	t.Parallel()
	files, err := protodesc.NewFiles(schemaSet(false))
	require.NoError(t, err)
	listener, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)
	server := grpc.NewServer()
	reflectionv1.RegisterServerReflectionServer(server, reflection.NewServerV1(reflection.ServerOptions{DescriptorResolver: files}))
	stopped := make(chan error, 1)
	go func() { stopped <- server.Serve(listener) }()
	t.Cleanup(func() { server.Stop(); assert.NoError(t, <-stopped) })

	output, _, err := run(t, nil, "crpc", "http://"+listener.Addr().String(), "--describe", "example.v1.Request", "--format", "json")
	require.ErrorIs(t, err, connectrpc.ErrReflectionProtocol)
	require.ErrorContains(t, err, "use swys grpc")
	assert.Empty(t, output)

	output, _, err = run(t, nil, "grpc", listener.Addr().String(), "--plaintext", "--describe", "example.v1.Request", "--format", "json")
	require.NoError(t, err, "the suggested command reflects the same server")
	assert.Contains(t, output, `"Request"`)
}

func TestCRPCSchemaResolvesAnyFromLocalTypes(t *testing.T) {
	t.Parallel()
	path := writeProtoset(t, anySchemaSet())
	server := echoServer(t, false, false)
	message := `{"payload":{"@type":"type.googleapis.com/example.v1.Request","text":"inside Any"}}`
	output, _, err := run(t, nil, "crpc", server.URL+echoMethod, "--protoset", path, "-d", message)
	require.NoError(t, err)
	assert.JSONEq(t, message, output)
}

func TestCRPCDiscoveryRequiresALiteralTrailingSlash(t *testing.T) {
	t.Parallel()
	path := writeProtoset(t, schemaSet(false))
	output, _, err := run(t, nil, "crpc", "https://example.test/rpc%2F", "--protoset", path)
	require.ErrorIs(t, err, connectrpc.ErrEndpoint)
	assert.Empty(t, output)
}

func TestCRPCDiscoveryModes(t *testing.T) {
	t.Parallel()
	file := writeProtoset(t, schemaSet(false))
	out, _, err := run(t, &unexpectedInput{t: t}, "crpc", "--protoset", file, "--list")
	require.NoError(t, err)
	assert.Equal(t, "example.v1.EchoService\n", out)
	out, _, err = run(t, &unexpectedInput{t: t}, "crpc", "--protoset", file, echoMethod, "--describe", "--list=false")
	require.NoError(t, err)
	assert.Contains(t, out, "example.v1.Request")
	for _, tc := range []struct {
		want string
		args []string
	}{
		{"--protoset requires a file path", []string{"--protoset", "", "--list"}},
		{"pass SERVICE/METHOD", []string{"--protoset", "missing.pb", "https://example.test" + echoMethod, "--template"}},
		{"requires a SYMBOL", []string{"--describe", "example.v1.EchoService"}},
		{"SERVICE/METHOD", []string{"--template", "example.v1.EchoService"}},
		{"mutually exclusive", []string{"--protoset", "missing.pb", "--list", "--describe"}},
		{"names a method", []string{"--protoset", "missing.pb", echoMethod, "--list"}},
		{"pass the target as an argument", []string{"--describe=example.v1.Request"}},
		{"--input applies only to invocation", []string{"--protoset", "missing.pb", echoMethod, "--template", "-i", "missing.json"}},
	} {
		_, _, err = run(t, &unexpectedInput{t: t}, append([]string{"crpc"}, tc.args...)...)
		require.ErrorContains(t, err, tc.want)
	}
}

func TestCRPCDiscoveryExplainsAmbiguousURL(t *testing.T) {
	t.Parallel()
	const service = "example.v1.EchoService"
	for _, args := range [][]string{
		{"--list", service},
		{"--list", service, "localhost"},
		{"--list", service, "localhost", "--auth-bearer-file", "missing-token"},
		{"--describe", service, "https://localhost"},
		{"--describe", service},
		{"--template", service + "/Echo"},
	} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			t.Parallel()
			// Expire reflection immediately and keep the endpoint on loopback.
			flags := []string{"crpc", "--reflection-timeout", "1ns", "--resolve", service + ":443:127.0.0.1"}
			_, _, err := run(t, &unexpectedInput{t: t}, append(flags, args...)...)
			hint := "read the argument as the URL"
			if len(args) > 2 {
				hint = "read the first argument as the URL"
			}
			require.ErrorContains(t, err, hint)
			assert.ErrorContains(t, err, "provide a URL or --protoset")
		})
	}
	server := startSchemaServer(t, http.NotFoundHandler())
	for _, address := range []string{server.URL, server.Listener.Addr().String()} {
		_, _, err := run(t, nil, "crpc", "--list", address)
		require.Error(t, err)
		assert.NotContains(t, err.Error(), "as the URL", address)
	}
}
