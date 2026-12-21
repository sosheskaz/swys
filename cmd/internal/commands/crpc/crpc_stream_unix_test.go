//go:build unix

package crpc_test

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"connectrpc.com/connect/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/structpb"

	"github.com/sosheskaz/swys/cmd"
	"github.com/sosheskaz/swys/cmd/internal/testcmd"
	"github.com/sosheskaz/swys/internal/contextio"
)

func TestCRPCStreamDeadlineBoundsFIFOOpen(t *testing.T) {
	t.Parallel()
	fifo := filepath.Join(t.TempDir(), "responses")
	require.NoError(t, syscall.Mkfifo(fifo, 0o600))
	var peer *os.File
	t.Cleanup(func() {
		if peer != nil {
			assert.NoError(t, peer.Close())
		}
	})
	cancel, done := streamToFIFO(t, fifo, "one response", "--timeout", "500ms")
	defer cancel()
	select {
	case err := <-done:
		require.ErrorIs(t, err, context.DeadlineExceeded)
		require.ErrorContains(t, err, "write Connect response")
	case <-time.After(5 * time.Second):
		// Release a stuck open before the command cleanup joins it.
		var err error
		peer, err = os.OpenFile(fifo, os.O_RDONLY|syscall.O_NONBLOCK, 0)
		require.NoError(t, err)
		t.Fatal("RPC deadline did not release the FIFO open")
	}
}

func TestCRPCStreamCancellationInterruptsBlockedFIFOWrite(t *testing.T) {
	t.Parallel()
	fifo := filepath.Join(t.TempDir(), "responses")
	require.NoError(t, syscall.Mkfifo(fifo, 0o600))
	input, err := os.OpenFile(fifo, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	require.NoError(t, err)
	readCtx, stopReading := context.WithCancel(t.Context())
	defer stopReading()
	reader, err := contextio.NewOwnedFileReader(readCtx, input)
	require.NoError(t, err)
	defer func() { assert.NoError(t, reader.Close()) }()
	text := strings.Repeat("x", 1<<20)
	cancel, done := streamToFIFO(t, fifo, text)
	defer cancel()

	// Keep the read end from seeing EOF before the command opens its writer.
	peer, err := os.OpenFile(fifo, os.O_WRONLY|syscall.O_NONBLOCK, 0)
	require.NoError(t, err)
	const prefix = `{"text":"x`
	first := make([]byte, len(prefix))
	prefixGuard := time.AfterFunc(10*time.Second, stopReading)
	_, readErr := io.ReadFull(reader, first)
	prefixGuard.Stop()
	require.NoError(t, peer.Close())
	require.NoError(t, readErr, "read first FIFO response bytes")
	if string(first) != prefix {
		t.Fatalf("FIFO response starts with %q, want %q", first, prefix)
	}

	// The single JSON response exceeds FIFO capacity. Pause after its prefix
	// so cancellation must interrupt the write before the reader drains it.
	cancel()
	var interrupted bool
	select {
	case err := <-done:
		require.ErrorIs(t, err, context.Canceled)
		require.ErrorContains(t, err, "write output FIFO")
		interrupted = true
	case <-time.After(5 * time.Second):
		t.Error("cancellation did not release the partially written FIFO response")
	}
	// Draining also releases a writer that ignored cancellation. Give this
	// cleanup its own deadline even if the response took time to arrive.
	drainGuard := time.AfterFunc(5*time.Second, stopReading)
	defer drainGuard.Stop()
	rest, err := io.ReadAll(reader)
	require.NoError(t, err, "drain FIFO")
	if interrupted {
		assert.Less(t, len(first)+len(rest), len(text))
	}
}

func streamToFIFO(t *testing.T, fifo, text string, flags ...string) (context.CancelFunc, <-chan error) {
	t.Helper()
	server := streamHandlerServer(t, connect.StreamTypeServer, func(_ context.Context, _ connect.Spec, stream connect.ServerStream) error {
		if err := stream.Receive(&structpb.Struct{}); err != nil {
			return fmt.Errorf("receive fixture request: %w", err)
		}
		return stream.Send(&structpb.Struct{Fields: map[string]*structpb.Value{"text": structpb.NewStringValue(text)}})
	})
	ctx, cancel := context.WithCancel(t.Context())
	root := cmd.NewCommandWithoutConfig()
	root.SetContext(ctx)
	args := []string{"crpc", server.URL + echoMethod, "--stream", "server", "-d", "{}", "-o", fifo}
	done := make(chan error, 1)
	go func() {
		defer close(done)
		_, _, err := testcmd.RunStreams(t, root, nil, append(args, flags...)...)
		done <- err
	}()
	t.Cleanup(func() {
		select {
		case <-done: //nolint:errcheck // the test owns the command result
		case <-time.After(5 * time.Second):
			t.Error("command continued after releasing the FIFO")
		}
	})
	return cancel, done
}
