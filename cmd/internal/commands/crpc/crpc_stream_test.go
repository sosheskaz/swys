package crpc_test

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect/v2"
	"connectrpc.com/connect/v2/connecthttp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/structpb"

	"github.com/sosheskaz/swys/cmd"
	"github.com/sosheskaz/swys/cmd/internal/cli/commandio"
	"github.com/sosheskaz/swys/cmd/internal/testcmd"
)

func TestCRPCBidiReceivesBeforeInputEOF(t *testing.T) {
	t.Parallel()
	t.Run("cleartext HTTP/2", func(t *testing.T) {
		t.Parallel()
		server := streamingServer(t, "bidi", false)
		assertBidiBeforeEOF(t, server.URL)
	})
	t.Run("HTTP/3", func(t *testing.T) {
		t.Parallel()
		url, ca := serveHTTP3(t, streamingHandler(t, "bidi", "HTTP/3.0"))
		assertBidiBeforeEOF(t, url, "--ca", ca, "--http", "3")
	})
}

func assertBidiBeforeEOF(t *testing.T, url string, flags ...string) {
	t.Helper()
	input, send := io.Pipe()
	t.Cleanup(func() { assert.NoError(t, input.Close()); assert.NoError(t, send.Close()) })
	output := &messageOutput{messages: make(chan string, 1)}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	root := cmd.NewCommandWithoutConfig()
	root.SetContext(ctx)
	finished := make(chan error, 1)
	go func() {
		args := append([]string{"crpc", url + echoMethod, "--stream", "bidi"}, flags...)
		finished <- testcmd.Run(t, root, input, output, io.Discard, args...)
	}()
	written := make(chan error, 1)
	go func() {
		_, err := io.WriteString(send, "{\"text\":\"first\"}\n")
		written <- err
	}()
	select {
	case err := <-finished:
		t.Fatalf("call finished before input EOF: %v", err)
	case message := <-output.messages:
		assert.JSONEq(t, `{"text":"first"}`, message)
	case <-ctx.Done():
		t.Fatal("response did not arrive while request input remained open")
	}
	require.NoError(t, <-written)
	require.NoError(t, send.Close())
	require.NoError(t, <-finished)
}

func TestCRPCEarlyCompletionCancelsBorrowedInput(t *testing.T) {
	t.Parallel()
	input := &blockedInput{started: make(chan struct{}), release: make(chan struct{})}
	t.Cleanup(func() { close(input.release) })
	server := streamHandlerServer(t, connect.StreamTypeBidi, func(ctx context.Context, _ connect.Spec, stream connect.ServerStream) error {
		select {
		case <-input.started:
		case <-ctx.Done():
			return ctx.Err()
		}
		return stream.Send(&structpb.Struct{})
	})
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	root := cmd.NewCommandWithoutConfig()
	root.SetContext(ctx)
	output, _, err := testcmd.RunStreams(t, root, input, "crpc", server.URL+echoMethod, "--stream", "bidi")
	require.NoError(t, err)
	assert.JSONEq(t, "{}", string(output))
	assert.False(t, input.closed.Load(), "cancellation must not close borrowed stdin")
}

func TestCRPCStreamKeepsMessagesOnFinalFailure(t *testing.T) {
	t.Parallel()
	for _, failure := range []string{"remote status", "broken output"} {
		t.Run(failure, func(t *testing.T) {
			t.Parallel()
			server := streamHandlerServer(t, connect.StreamTypeServer, func(ctx context.Context, _ connect.Spec, stream connect.ServerStream) error {
				var request structpb.Struct
				if err := stream.Receive(&request); err != nil {
					return fmt.Errorf("receive fixture request: %w", err)
				}
				if err := stream.Send(&request); err != nil {
					return fmt.Errorf("send fixture response: %w", err)
				}
				if failure == "remote status" {
					return connect.NewError(connect.CodeUnavailable, "fixture unavailable")
				}
				<-ctx.Done()
				return ctx.Err()
			})
			args := []string{"crpc", server.URL + echoMethod, "--stream", "server", "-d", `{"received":true}`, "--timeout", "5s"}
			if failure == "broken output" {
				root := cmd.NewCommandWithoutConfig()
				root.SetContext(t.Context())
				err := testcmd.Run(t, root, strings.NewReader(""), failingOutput{}, io.Discard, args...)
				require.ErrorIs(t, err, errBrokenOutput)
				return
			}
			output := filepath.Join(t.TempDir(), "replies.b64")
			require.NoError(t, os.WriteFile(output, []byte("previous reply\n"), 0o600))
			_, _, err := run(t, nil, append(args, "-o", output, "-e", "base64")...)
			require.Error(t, err)
			assert.Equal(t, connect.CodeUnavailable, connect.CodeOf(err))
			data, err := os.ReadFile(output)
			require.NoError(t, err)
			message, err := base64.StdEncoding.DecodeString(string(data))
			require.NoError(t, err)
			assert.JSONEq(t, `{"received":true}`, string(message))
		})
	}
}

func TestCRPCStreamKeepsMessagesOnWaitDeadline(t *testing.T) {
	t.Parallel()
	server := streamHandlerServer(t, connect.StreamTypeBidi, func(ctx context.Context, _ connect.Spec, stream connect.ServerStream) error {
		var request structpb.Struct
		if err := stream.Receive(&request); err != nil {
			return fmt.Errorf("receive fixture request: %w", err)
		}
		if err := stream.Send(&request); err != nil {
			return fmt.Errorf("send fixture response: %w", err)
		}
		<-ctx.Done()
		return ctx.Err()
	})
	input, send := io.Pipe()
	t.Cleanup(func() { assert.NoError(t, input.Close()); assert.NoError(t, send.Close()) })
	output := &messageOutput{messages: make(chan string, 1)}
	root := cmd.NewCommandWithoutConfig()
	root.SetContext(t.Context())
	finished := make(chan error, 1)
	go func() {
		finished <- testcmd.Run(t, root, input, output, io.Discard,
			"crpc", server.URL+echoMethod, "--stream", "bidi", "--wait", "20ms", "--timeout", "5s")
	}()
	_, err := io.WriteString(send, "{\"received\":true}\n")
	require.NoError(t, err)
	// Ending input starts the drain timer, so wait for the response first; a
	// server stream starts it as soon as the request is written.
	select {
	case message := <-output.messages:
		assert.JSONEq(t, `{"received":true}`, message)
	case err := <-finished:
		t.Fatalf("command finished before its response: %v", err)
	}
	require.NoError(t, send.Close())
	err = <-finished
	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.ErrorContains(t, err, "response drain timed out")
}

func TestCRPCClientStreamSendsNoInventedEmptyMessage(t *testing.T) {
	t.Parallel()
	server := streamingServer(t, "client", false)
	output, _, err := run(t, nil, "crpc", server.URL+echoMethod, "--stream", "client", "--stdin", "never")
	require.NoError(t, err)
	assert.JSONEq(t, `{"count":0}`, output)
}

func TestCRPCStreamPreservesOutputUntilFirstResponse(t *testing.T) {
	t.Parallel()
	server := streamingServer(t, "client", false)
	output := filepath.Join(t.TempDir(), "reply.jsonl")
	for _, existing := range []bool{false, true} {
		if existing {
			require.NoError(t, os.WriteFile(output, []byte("previous reply\n"), 0o600))
		}
		_, _, err := run(t, strings.NewReader("{\"text\":\n"), "crpc", server.URL+echoMethod,
			"--stream", "client", "-o", output)
		require.ErrorContains(t, err, "parse Connect JSON")
		data, err := os.ReadFile(output)
		if existing {
			require.NoError(t, err)
			assert.Equal(t, "previous reply\n", string(data))
		} else {
			assert.ErrorIs(t, err, os.ErrNotExist)
		}
	}
}

func TestCRPCStreamRejectsInvalidDestinationBeforeCall(t *testing.T) {
	t.Parallel()
	var calls atomic.Int32
	server := streamHandlerServer(t, connect.StreamTypeServer, func(_ context.Context, _ connect.Spec, stream connect.ServerStream) error {
		calls.Add(1)
		return stream.Send(&structpb.Struct{})
	})
	args := []string{"crpc", server.URL + echoMethod, "--stream", "server", "-d", "{}"}
	_, _, err := run(t, nil, append(args, "-o", t.TempDir())...)
	require.ErrorIs(t, err, commandio.ErrOutputIsDirectory)
	if runtime.GOOS != "windows" {
		_, _, err = run(t, nil, append(args, "-o", os.DevNull, "--mode", "0600")...)
		require.ErrorIs(t, err, commandio.ErrModeRequiresRegularOutput)
	}
	assert.Zero(t, calls.Load())
}

func TestCRPCStreamProtectsRequestFileWhenOpeningDeferredOutput(t *testing.T) {
	t.Parallel()
	directory := t.TempDir()
	input := filepath.Join(directory, "request.json")
	output := filepath.Join(directory, "replies.jsonl")
	original := []byte("{\n  \"text\": \"request\"\n}\n")
	require.NoError(t, os.WriteFile(input, original, 0o600))
	before, err := os.Stat(input)
	require.NoError(t, err)

	server := streamHandlerServer(t, connect.StreamTypeServer, func(_ context.Context, _ connect.Spec, stream connect.ServerStream) error {
		var request structpb.Struct
		if err := stream.Receive(&request); err != nil {
			return fmt.Errorf("receive fixture request: %w", err)
		}
		assert.Equal(t, "request", request.GetFields()["text"].GetStringValue())
		// Link the destination after preflight but before the first reply
		// triggers the deferred open.
		if err := os.Link(input, output); err != nil {
			return fmt.Errorf("link fixture output to request: %w", err)
		}
		return stream.Send(&structpb.Struct{})
	})
	args := []string{"crpc", server.URL + echoMethod, "--stream", "server", "--input", input, "--output", output, "--timeout", "5s"}
	if runtime.GOOS != "windows" {
		args = append(args, "--mode", "0644")
	}
	_, _, runErr := run(t, nil, args...)

	got, err := os.ReadFile(input)
	require.NoError(t, err)
	after, err := os.Stat(output)
	require.NoError(t, err)
	assert.True(t, os.SameFile(before, after), "the deferred destination must name the request file")
	assert.Equal(t, original, got)
	assert.Equal(t, before.Mode().Perm(), after.Mode().Perm())
	require.ErrorIs(t, runErr, commandio.ErrSameInputOutput)
}

func TestCRPCStreamPreservesOutputOnEarlyStatus(t *testing.T) {
	t.Parallel()
	server := streamHandlerServer(t, connect.StreamTypeServer, func(_ context.Context, _ connect.Spec, stream connect.ServerStream) error {
		if err := stream.Receive(&structpb.Struct{}); err != nil {
			return fmt.Errorf("receive fixture request: %w", err)
		}
		return connect.NewError(connect.CodeUnavailable, "fixture unavailable")
	})
	output := filepath.Join(t.TempDir(), "reply.jsonl")
	require.NoError(t, os.WriteFile(output, []byte("previous reply\n"), 0o600))
	_, _, err := run(t, nil, "crpc", server.URL+echoMethod, "--stream", "server", "-d", "{}", "-o", output)
	require.Error(t, err)
	assert.Equal(t, connect.CodeUnavailable, connect.CodeOf(err))
	data, err := os.ReadFile(output)
	require.NoError(t, err)
	assert.Equal(t, "previous reply\n", string(data))
}

func TestCRPCStreamReplacesOutputOnEmptySuccess(t *testing.T) {
	t.Parallel()
	server := streamHandlerServer(t, connect.StreamTypeServer, func(_ context.Context, _ connect.Spec, stream connect.ServerStream) error {
		return stream.Receive(&structpb.Struct{})
	})
	output := filepath.Join(t.TempDir(), "reply.jsonl")
	require.NoError(t, os.WriteFile(output, []byte("previous reply\n"), 0o600))
	_, _, err := run(t, nil, "crpc", server.URL+echoMethod, "--stream", "server", "-d", "{}", "-o", output)
	require.NoError(t, err)
	data, err := os.ReadFile(output)
	require.NoError(t, err)
	assert.Empty(t, data)
}

func TestCRPCStreamRequiresTerminalStatus(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(output http.ResponseWriter, _ *http.Request) {
		output.Header().Set("Content-Type", "application/connect+json")
		// A complete JSON envelope without the required end-of-stream envelope.
		_, err := output.Write([]byte{0, 0, 0, 0, 2, '{', '}'})
		assert.NoError(t, err)
	}))
	t.Cleanup(server.Close)
	output, _, err := run(t, nil, "crpc", server.URL+echoMethod, "--stream", "server", "-d", "{}")
	require.Error(t, err)
	assert.JSONEq(t, "{}", output)
}

func TestCRPCStreamingTimeoutIncludesInputPauses(t *testing.T) {
	t.Parallel()
	server := streamingServer(t, "bidi", false)
	input := &blockedInput{started: make(chan struct{}), release: make(chan struct{})}
	t.Cleanup(func() { close(input.release) })
	_, _, err := run(t, input, "crpc", server.URL+echoMethod, "--stream", "bidi", "--timeout", "20ms")
	require.ErrorIs(t, err, context.DeadlineExceeded)
	assert.False(t, input.closed.Load())
}

func TestCRPCStreamingOverTLSHTTP2(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"server", "client", "bidi"} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			server := streamingServer(t, mode, true)
			output, diagnostics, err := run(t, nil, "crpc", server.URL+echoMethod, "--stream", mode, "--insecure", "-d", `{}`, "-v")
			require.NoError(t, err)
			assert.NotEmpty(t, output)
			assert.Contains(t, diagnostics, "Connect transport: HTTP/2.0")
		})
	}
}

func TestCRPCBidiExplainsHTTP2Requirement(t *testing.T) {
	t.Parallel()
	server := echoServer(t, false, false)
	_, _, err := run(t, nil, "crpc", server.URL+echoMethod, "--stream", "bidi", "-d", "{}", "--timeout", "1s")
	require.ErrorContains(t, err, "HTTP/2 required")
}

func streamHandlerServer(t *testing.T, kind connect.StreamType, handler connect.ServerFunc) *httptest.Server {
	t.Helper()
	service := connect.NewServer()
	service.Register(connect.Method{Spec: connect.Spec{Procedure: echoMethod, StreamType: kind}, Handler: handler})
	mux := http.NewServeMux()
	connecthttp.Mount(mux, service)
	server := httptest.NewUnstartedServer(mux)
	server.Config.Protocols = new(http.Protocols)
	server.Config.Protocols.SetHTTP1(true)
	server.Config.Protocols.SetUnencryptedHTTP2(true)
	server.Start()
	t.Cleanup(server.Close)
	return server
}

type messageOutput struct{ messages chan string }

func (output *messageOutput) Write(data []byte) (int, error) {
	output.messages <- string(data)
	return len(data), nil
}

type blockedInput struct {
	started, release chan struct{}
	once             sync.Once
	closed           atomic.Bool
}

func (input *blockedInput) Read([]byte) (int, error) {
	input.once.Do(func() { close(input.started) })
	<-input.release
	return 0, io.EOF
}
func (input *blockedInput) Close() error { input.closed.Store(true); return nil }

var errBrokenOutput = errors.New("fixture output failed")

type failingOutput struct{}

func (failingOutput) Write([]byte) (int, error) { return 0, errBrokenOutput }

func TestCRPCResponseWaitBoundsWithheldHeaders(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"unary", "server", "client"} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			server := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, request *http.Request) {
				_, err := io.Copy(io.Discard, request.Body)
				assert.NoError(t, err)
				<-request.Context().Done()
			}))
			t.Cleanup(server.Close)
			output, _, err := run(t, nil, "crpc", server.URL+echoMethod, "--stream", mode, "-d", "{}", "--wait", "20ms", "--timeout", "2s")
			require.ErrorIs(t, err, context.DeadlineExceeded)
			require.ErrorContains(t, err, "response drain timed out", "--wait must cover a server that sends no response headers")
			assert.Empty(t, output)
		})
	}
}

func TestCRPCResponseWaitBoundsEarlyHTTP2Rejection(t *testing.T) {
	t.Parallel()
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(output http.ResponseWriter, request *http.Request) {
		assert.Equal(t, "HTTP/2.0", request.Proto)
		output.Header().Set("Content-Type", "application/json")
		output.WriteHeader(http.StatusBadRequest)
		assert.NoError(t, http.NewResponseController(output).Flush())
		<-request.Context().Done()
	}))
	server.EnableHTTP2 = true
	server.StartTLS()
	t.Cleanup(server.Close)
	// Exceed HTTP/2's upload window so the rejection interrupts request writing.
	message := `{"text":"` + strings.Repeat("x", 2<<20) + `"}`
	output, _, err := run(t, strings.NewReader(message), "crpc", server.URL+echoMethod,
		"--insecure", "--wait", "20ms", "--timeout", "2s")
	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.ErrorContains(t, err, "response drain timed out", "an aborted upload must still bound the error response body")
	assert.Empty(t, output)
}
