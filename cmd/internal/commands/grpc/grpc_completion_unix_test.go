//go:build unix

package grpc_test

import (
	"errors"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestGRPCCompletionDoesNotOpenFIFOFiles(t *testing.T) {
	t.Parallel()

	address, _, record := startGRPCFixture(t, grpcFixtureReflectionBoth, false)
	// Parallel cases run only after this function returns, so count connections
	// once they have all finished.
	t.Cleanup(func() {
		if connections := record.connectionCount(); connections != 0 {
			t.Errorf("FIFO completion opened %d network connections, want none", connections)
		}
	})
	for _, test := range []struct {
		name string
		flag string
	}{
		{name: "protoset", flag: "--protoset"},
		{name: "custom CA", flag: "--ca"},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			// Each case owns its FIFO, so one case's reader checks cannot wake or
			// hide an open made by the other.
			fifo := filepath.Join(t.TempDir(), "completion.fifo")
			require.NoError(t, syscall.Mkfifo(fifo, 0o600))
			// Opening the FIFO without a writer would block completion. Rather than
			// timing completion, which a slow host can fail, wake such an open after
			// a generous wait and fail only if there was one.
			released := make(chan bool, 1)
			guard := time.AfterFunc(10*time.Second, func() { released <- grpcFIFOHasReader(t, fifo) })
			values, directive := completeGRPCCommand(t, address, test.flag, fifo, "fixture.")
			if !guard.Stop() && <-released {
				t.Fatal("completion blocked opening the FIFO until the test released it")
			}
			if len(values) != 0 {
				t.Fatalf("FIFO completion = %q, want no candidates", values)
			}
			assertGRPCCompletionDirective(t, directive)
			// An open that completion gave up on would still be waiting for a writer.
			require.False(t, grpcFIFOHasReader(t, fifo), "completion left a reader on the FIFO")
		})
	}
}

// grpcFIFOHasReader opens fifo's write end without blocking. That fails with
// ENXIO only when no reader has the FIFO open or is waiting in open for a
// writer, and it wakes a waiting reader.
func grpcFIFOHasReader(t *testing.T, fifo string) bool {
	t.Helper()
	descriptor, err := syscall.Open(fifo, syscall.O_WRONLY|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if errors.Is(err, syscall.ENXIO) {
		return false
	}
	if err != nil {
		t.Errorf("probe FIFO reader: %v", err)
		return false
	}
	if err := syscall.Close(descriptor); err != nil {
		t.Errorf("close FIFO probe: %v", err)
	}
	return true
}
