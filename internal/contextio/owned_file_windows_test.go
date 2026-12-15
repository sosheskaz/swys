//go:build windows

package contextio

import (
	"context"
	"os"
	"sync"
	"syscall"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestOwnedPipeCloseBeforeReadSubmission(t *testing.T) {
	t.Parallel()
	observe := func(owned *ownedFileReader) <-chan struct{} {
		pipe, ok := owned.reader.(*windowsPipeReader)
		require.True(t, ok, "unexpected platform pipe reader %T", owned.reader)
		entered, release := make(chan struct{}), make(chan struct{})
		submit := sync.OnceFunc(func() { close(release) })
		t.Cleanup(submit)
		pipe.reader = &enteredFileReader{reader: pipe.reader, entered: entered, release: release}
		pipe.raw = &delayedPipeSubmission{RawConn: pipe.raw, submit: submit}
		return entered
	}
	reader, input, readDone := startOwnedPipeRead(context.WithoutCancel(t.Context()), t, observe)

	closeEnteredReader(t, reader)
	result := awaitOwnedRead(t, readDone, "Close before ReadFile submission")
	require.Zero(t, result.n)
	require.ErrorIs(t, result.err, os.ErrClosed)
	require.True(t, fileClosed(input), "owned pipe remained open after Close")
}

type delayedPipeSubmission struct {
	syscall.RawConn
	submit func()
	missed bool
}

func (pipe *delayedPipeSubmission) Control(fn func(uintptr)) error {
	// Keep the admitted Read out of the kernel through the first CancelIoEx.
	// Release it only once cleanup retries after finding no pending I/O.
	if pipe.missed {
		pipe.submit()
	}
	err := pipe.RawConn.Control(fn)
	pipe.missed = true
	return err //nolint:wrapcheck // retain the real handle's Control error
}
