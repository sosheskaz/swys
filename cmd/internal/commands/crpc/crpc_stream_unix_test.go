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
)

func TestCRPCStreamDeadlineBoundsFIFOOutput(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"no reader", "paused reader"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			fifo := filepath.Join(t.TempDir(), "responses")
			require.NoError(t, syscall.Mkfifo(fifo, 0o600))
			text := "one response"
			var reader *os.File
			t.Cleanup(func() {
				if reader != nil {
					assert.NoError(t, reader.Close())
				}
			})
			if name == "paused reader" {
				var err error
				reader, err = os.OpenFile(fifo, os.O_RDONLY|syscall.O_NONBLOCK, 0)
				require.NoError(t, err)
				text = strings.Repeat("x", 1<<20)
			}
			served := make(chan struct{})
			server := streamHandlerServer(t, connect.StreamTypeServer, func(_ context.Context, _ connect.Spec, stream connect.ServerStream) error {
				if err := stream.Receive(&structpb.Struct{}); err != nil {
					return fmt.Errorf("receive fixture request: %w", err)
				}
				close(served)
				return stream.Send(&structpb.Struct{Fields: map[string]*structpb.Value{"text": structpb.NewStringValue(text)}})
			})
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			root := cmd.NewCommand()
			root.SetContext(ctx)
			done := make(chan error, 1)
			go func() {
				_, _, err := testcmd.RunStreams(t, root, nil, "crpc", server.URL+echoMethod,
					"--stream", "server", "-d", "{}", "-o", fifo, "--timeout", "500ms")
				done <- err
			}()
			select {
			case err := <-done:
				require.ErrorIs(t, err, context.DeadlineExceeded)
				if reader != nil {
					data, err := io.ReadAll(reader)
					require.NoError(t, err)
					assert.True(t, strings.HasPrefix(string(data), `{"text":"x`))
					assert.Less(t, len(data), len(text))
				}
			case <-time.After(3 * time.Second):
				t.Error("RPC deadline did not release the blocked FIFO output")
				cancel()
				if reader != nil {
					require.NoError(t, reader.Close())
					reader = nil
				} else {
					var err error
					reader, err = os.OpenFile(fifo, os.O_RDONLY|syscall.O_NONBLOCK, 0)
					require.NoError(t, err)
				}
				select {
				case <-done: //nolint:errcheck // join after recording the missed deadline
				case <-time.After(3 * time.Second):
					t.Error("command continued after releasing the FIFO")
				}
			}
			select {
			case <-served:
			default:
				t.Error("fixture did not receive the request")
			}
		})
	}
}
