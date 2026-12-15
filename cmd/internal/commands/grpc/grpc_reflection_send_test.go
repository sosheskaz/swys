package grpc_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	reflectionv1 "google.golang.org/grpc/reflection/grpc_reflection_v1"
	reflectionv1alpha "google.golang.org/grpc/reflection/grpc_reflection_v1alpha"
	"google.golang.org/grpc/status"

	grpccommand "github.com/sosheskaz/swys/cmd/internal/commands/grpc"
)

var errGRPCTestReflectionSend = errors.New("fixture reflection send failed")

func TestGRPCListServicesRequiresAServiceList(t *testing.T) {
	t.Parallel()
	for _, method := range []string{
		reflectionv1.ServerReflection_ServerReflectionInfo_FullMethodName,
		reflectionv1alpha.ServerReflection_ServerReflectionInfo_FullMethodName,
	} {
		t.Run(method, func(t *testing.T) {
			t.Parallel()
			for _, valid := range []bool{true, false} {
				server := grpc.NewServer(grpc.UnknownServiceHandler(func(_ any, stream grpc.ServerStream) error {
					if actual, _ := grpc.MethodFromServerStream(stream); actual != method {
						return status.Error(codes.Unimplemented, "version unavailable")
					}
					// The v1 and v1alpha requests and responses are wire-compatible.
					if err := stream.RecvMsg(new(reflectionv1.ServerReflectionRequest)); err != nil {
						return fmt.Errorf("receive list request: %w", err)
					}
					reply := &reflectionv1.ServerReflectionResponse{}
					if valid {
						reply.MessageResponse = &reflectionv1.ServerReflectionResponse_ListServicesResponse{
							ListServicesResponse: &reflectionv1.ListServiceResponse{},
						}
					} else {
						reply.MessageResponse = &reflectionv1.ServerReflectionResponse_FileDescriptorResponse{
							FileDescriptorResponse: &reflectionv1.FileDescriptorResponse{},
						}
					}
					return stream.SendMsg(reply)
				}))
				fixture := httptest.NewUnstartedServer(server)
				fixture.Config.Protocols = new(http.Protocols)
				fixture.Config.Protocols.SetUnencryptedHTTP2(true)
				fixture.Start()
				t.Cleanup(fixture.Close)
				output, _, err := executeRootStreams(t, "grpc", strings.TrimPrefix(fixture.URL, "http://"), "--plaintext", "--format", "json")
				if valid {
					require.NoError(t, err)
					require.JSONEq(t, "[]", output)
				} else {
					require.ErrorContains(t, err, "invalid gRPC reflection response")
					require.Empty(t, output)
				}
			}
		})
	}
}

func TestGRPCReflectionSendEOFUsesTerminalStatusForV1Fallback(t *testing.T) {
	t.Parallel()

	address, _, record := startGRPCFixture(t, grpcFixtureReflectionV1Alpha, false)
	var receiveCalls atomic.Int32
	connection := newGRPCSendOverrideConnection(
		t,
		address,
		reflectionv1.ServerReflection_ServerReflectionInfo_FullMethodName,
		io.EOF,
		true,
		&receiveCalls,
	)

	services, err := grpccommand.ExportReflectSchema(t.Context(), connection)
	require.NoError(t, err, "recover v1 terminal status and fall back to v1alpha: %v", err)
	require.Contains(t, services, grpcFixtureServiceName)
	require.Equal(t, int32(1), receiveCalls.Load(), "reflection receives")
	if _, alphaCalls := record.reflectionCounts(); alphaCalls != 1 {
		t.Fatalf("v1alpha fallback calls = %d, want one", alphaCalls)
	}
}

func TestGRPCReflectionPreservesNonEOFSendError(t *testing.T) {
	t.Parallel()

	address, _, _ := startGRPCFixture(t, grpcFixtureReflectionBoth, false)
	var receiveCalls atomic.Int32
	connection := newGRPCSendOverrideConnection(
		t,
		address,
		reflectionv1.ServerReflection_ServerReflectionInfo_FullMethodName,
		errGRPCTestReflectionSend,
		false,
		&receiveCalls,
	)

	set, services, err := grpccommand.ExportReflectV1(t.Context(), connection)
	require.ErrorIs(t, err, errGRPCTestReflectionSend)
	require.Nil(t, set)
	require.Nil(t, services)
	require.Equal(t, int32(0), receiveCalls.Load(), "reflection receives")
}

func TestGRPCReflectionV1AlphaSendEOFUsesTerminalStatus(t *testing.T) {
	t.Parallel()

	address, _, _ := startGRPCFixture(t, grpcFixtureReflectionV1, false)
	var receiveCalls atomic.Int32
	connection := newGRPCSendOverrideConnection(
		t,
		address,
		reflectionv1alpha.ServerReflection_ServerReflectionInfo_FullMethodName,
		io.EOF,
		true,
		&receiveCalls,
	)

	reflectionStatus, err := grpccommand.ExportReflectV1Alpha(t.Context(), connection)
	require.Equal(t, codes.Unimplemented, status.Code(err), "v1alpha terminal status: %v", err)
	require.Equal(t, codes.Unimplemented, reflectionStatus.Code(), "v1alpha recorded status")
	require.NotErrorIs(t, err, io.EOF, "terminal status must not be masked by Send EOF")
	require.Equal(t, int32(1), receiveCalls.Load(), "reflection receives")
}

type grpcSendOverrideStream struct {
	grpc.ClientStream
	sendErr      error
	receiveCalls *atomic.Int32
	forwardSend  bool
}

func (stream *grpcSendOverrideStream) SendMsg(message any) error {
	if stream.forwardSend {
		err := stream.ClientStream.SendMsg(message)
		if err != nil && !errors.Is(err, io.EOF) {
			return fmt.Errorf("forward intercepted reflection request: %w", err)
		}
	}
	return stream.sendErr
}

func (stream *grpcSendOverrideStream) RecvMsg(message any) error {
	stream.receiveCalls.Add(1)
	return stream.ClientStream.RecvMsg(message) //nolint:wrapcheck // preserve the real terminal stream status
}

func newGRPCSendOverrideConnection(
	t *testing.T,
	address string,
	method string,
	sendErr error,
	forwardSend bool,
	receiveCalls *atomic.Int32,
) *grpc.ClientConn {
	t.Helper()

	connection, err := grpc.NewClient(
		address,
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithStreamInterceptor(func(
			ctx context.Context,
			descriptor *grpc.StreamDesc,
			client *grpc.ClientConn,
			actualMethod string,
			streamer grpc.Streamer,
			options ...grpc.CallOption,
		) (grpc.ClientStream, error) {
			stream, err := streamer(ctx, descriptor, client, actualMethod, options...)
			if err != nil || actualMethod != method {
				return stream, err
			}
			return &grpcSendOverrideStream{
				ClientStream: stream,
				sendErr:      sendErr,
				receiveCalls: receiveCalls,
				forwardSend:  forwardSend,
			}, nil
		}),
	)
	require.NoError(t, err, "create intercepted gRPC client: %v", err)
	t.Cleanup(func() {
		if err := connection.Close(); err != nil {
			t.Errorf("close intercepted gRPC client: %v", err)
		}
	})
	return connection
}
