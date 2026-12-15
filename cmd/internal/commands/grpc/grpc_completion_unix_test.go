//go:build unix

package grpc_test

import (
	"errors"
	"fmt"
	"path/filepath"
	"sync"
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
			var blocked bool
			var probeErr error
			probed := make(chan struct{})
			guard := time.AfterFunc(10*time.Second, func() {
				defer close(probed)
				blocked, probeErr = grpcFIFOHasReader(fifo)
			})
			// However the case ends, stop the guard, and let a probe already under
			// way finish before the FIFO is removed.
			stopGuard := sync.OnceFunc(func() {
				if !guard.Stop() {
					<-probed
				}
			})
			t.Cleanup(stopGuard)
			values, directive := completeGRPCCommand(t, address, test.flag, fifo, "fixture.")
			stopGuard()
			require.NoError(t, probeErr, "probe FIFO reader")
			require.False(t, blocked, "completion blocked opening the FIFO until the test released it")
			if len(values) != 0 {
				t.Fatalf("FIFO completion = %q, want no candidates", values)
			}
			assertGRPCCompletionDirective(t, directive)
			// An open that completion gave up on would still be waiting for a writer.
			reader, err := grpcFIFOHasReader(fifo)
			require.NoError(t, err, "probe FIFO reader")
			require.False(t, reader, "completion left a reader on the FIFO")
		})
	}
}

// grpcFIFOHasReader opens fifo's write end without blocking. That fails with
// ENXIO only when no reader has the FIFO open or is waiting in open for a
// writer, and it wakes a waiting reader.
func grpcFIFOHasReader(fifo string) (bool, error) {
	descriptor, err := syscall.Open(fifo, syscall.O_WRONLY|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if errors.Is(err, syscall.ENXIO) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("open FIFO write end: %w", err)
	}
	if err := syscall.Close(descriptor); err != nil {
		return true, fmt.Errorf("close FIFO write end: %w", err)
	}
	return true, nil
}
