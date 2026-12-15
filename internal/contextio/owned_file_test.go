package contextio

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var errOwnedFileCanceled = errors.New("owned file canceled")

func TestOwnedFileReaderCanceledConstructorClosesInput(t *testing.T) {
	t.Parallel()
	file := openOwnedTestFile(t, []byte("unread"))
	ctx, cancel := context.WithCancelCause(t.Context())
	cancel(errOwnedFileCanceled)

	reader, err := NewOwnedFileReader(ctx, file)

	if reader != nil || !errors.Is(err, errOwnedFileCanceled) {
		if reader != nil {
			_ = reader.Close() //nolint:errcheck // reclaim an unexpected constructor result before failing
		}
		t.Fatalf("NewOwnedFileReader = (%v, %v), want (nil, cancellation cause)", reader, err)
	}
	if !fileClosed(file) {
		t.Fatal("owned input remained open after constructor failure")
	}
}

func TestOwnedFileReaderRefusesReadAfterCancellation(t *testing.T) {
	t.Parallel()
	file := openOwnedTestFile(t, []byte("unread"))
	ctx, cancel := context.WithCancelCause(t.Context())
	reader, err := NewOwnedFileReader(ctx, file)
	require.NoError(t, err)
	t.Cleanup(func() { _ = reader.Close() }) //nolint:errcheck // test cleanup is best effort
	buffer := bytes.Repeat([]byte{0xa5}, 6)

	cancel(errOwnedFileCanceled)
	n, err := reader.Read(buffer)

	require.Zero(t, n)
	require.ErrorIs(t, err, errOwnedFileCanceled)
	assert.Equal(t, bytes.Repeat([]byte{0xa5}, len(buffer)), buffer, "caller buffer after cancellation")
}

func TestOwnedFileReaderStreamsRegularFilesWithoutReadAhead(t *testing.T) {
	t.Parallel()
	for _, size := range []int{0, 1, 32*1024 - 1, 32 * 1024, 32*1024 + 1} {
		t.Run(strconv.Itoa(size), func(t *testing.T) {
			t.Parallel()
			content := make([]byte, size+1)
			for index := range content {
				content[index] = byte(index % 251)
			}
			file := openOwnedTestFile(t, content)
			reader, err := NewOwnedFileReader(nil, file) //nolint:staticcheck // nil context is an explicit supported input
			require.NoError(t, err)
			t.Cleanup(func() { _ = reader.Close() }) //nolint:errcheck // test cleanup is best effort

			buffer := make([]byte, size)
			n, err := reader.Read(buffer)
			require.Equal(t, size, n, "requested byte count")
			require.NoError(t, err)
			require.Equal(t, content[:size], buffer[:n])
			offset, err := file.Seek(0, io.SeekCurrent)
			require.NoError(t, err)
			require.Equal(t, int64(size), offset, "no bytes read ahead")

			remainder, err := io.ReadAll(reader)
			require.NoError(t, err)
			require.Equal(t, content[size:], remainder)
			endN, endErr := reader.Read(make([]byte, 1))
			assert.Zero(t, endN, "Read after EOF")
			assert.ErrorIs(t, endErr, io.EOF)
		})
	}
}

func TestOwnedFileReaderCloseIsIdempotentAndClosesInput(t *testing.T) {
	t.Parallel()
	file := openOwnedTestFile(t, []byte("data"))
	reader, err := NewOwnedFileReader(context.WithoutCancel(t.Context()), file)
	require.NoError(t, err)
	require.False(t, fileClosed(file), "owned input closed before Close")

	firstErr := reader.Close()
	secondErr := reader.Close()

	assert.NoError(t, firstErr, "first Close")
	assert.NoError(t, secondErr, "second Close")
	require.True(t, fileClosed(file), "owned input remained open after Close")
	n, err := reader.Read(make([]byte, 1))
	assert.Zero(t, n, "Read after Close")
	assert.ErrorIs(t, err, os.ErrClosed, "Read after Close")
}

func TestOwnedFileReaderCancellationReleasesEnteredRead(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancelCause(t.Context())
	_, input, readDone := startOwnedPipeRead(ctx, t, observeEnteredRead)

	cancel(errOwnedFileCanceled)
	result := awaitOwnedRead(t, readDone, "cancellation")
	require.Zero(t, result.n)
	require.ErrorIs(t, result.err, errOwnedFileCanceled)
	waitUntil(t, func() bool { return fileClosed(input) }, "cancellation left the entered reader's owned input open")
}

func TestOwnedFileReaderCloseReleasesEnteredRead(t *testing.T) {
	t.Parallel()
	reader, input, readDone := startOwnedPipeRead(context.WithoutCancel(t.Context()), t, observeEnteredRead)

	closeEnteredReader(t, reader)
	result := awaitOwnedRead(t, readDone, "Close")
	require.Zero(t, result.n)
	require.Error(t, result.err)
	require.True(t, fileClosed(input), "entered reader input remained open after Close")
}

type ownedReadResult struct {
	err error
	n   int
}

type enteredFileReader struct {
	reader  io.Reader
	entered chan struct{}
	release <-chan struct{}
	once    sync.Once
}

func (reader *enteredFileReader) Read(buffer []byte) (int, error) {
	reader.once.Do(func() { close(reader.entered) })
	if reader.release != nil {
		<-reader.release
	}
	return reader.reader.Read(buffer) //nolint:wrapcheck // expose the delegated reader's result to the wrapper
}

func observeEnteredRead(owned *ownedFileReader) <-chan struct{} {
	entered := make(chan struct{})
	owned.reader = &enteredFileReader{reader: owned.reader, entered: entered}
	return entered
}

func startOwnedPipeRead(
	ctx context.Context,
	t *testing.T,
	observe func(*ownedFileReader) <-chan struct{},
) (*ownedFileReader, *os.File, <-chan ownedReadResult) {
	t.Helper()
	input, writer, err := os.Pipe()
	require.NoError(t, err)
	stream, err := NewOwnedFileReader(ctx, input)
	if err != nil {
		t.Fatalf("construct owned pipe reader: %v", errors.Join(err, writer.Close()))
	}
	var readDone chan ownedReadResult
	t.Cleanup(func() {
		// Keep the peer open through the assertions. Only cleanup may release a stuck read.
		_ = writer.Close() //nolint:errcheck // test cleanup is best effort
		closeEnteredReader(t, stream)
		if readDone != nil {
			select {
			case <-readDone:
			case <-time.After(5 * time.Second):
				t.Error("entered delegated Read remained blocked after cleanup")
			}
		}
	})
	owned, ok := stream.(*ownedFileReader)
	require.True(t, ok, "unexpected owned pipe reader %T", stream)
	entered := observe(owned)
	readDone = make(chan ownedReadResult, 1)
	go func() {
		defer close(readDone)
		n, err := owned.Read(make([]byte, 1))
		readDone <- ownedReadResult{err: err, n: n}
	}()
	waitForSignal(t, entered, "owned reader did not enter its delegated Read")
	return owned, input, readDone
}

func closeEnteredReader(t *testing.T, reader io.Closer) {
	t.Helper()
	closed := make(chan error, 1)
	go func() { closed <- reader.Close() }()
	select {
	case err := <-closed:
		if err != nil {
			t.Errorf("Close entered reader: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Error("Close remained blocked with an entered delegated Read")
	}
}

func awaitOwnedRead(t *testing.T, readDone <-chan ownedReadResult, operation string) ownedReadResult {
	t.Helper()
	select {
	case result := <-readDone:
		return result
	case <-time.After(2 * time.Second):
		t.Fatalf("%s did not release an entered delegated Read", operation)
		return ownedReadResult{}
	}
}

func openOwnedTestFile(t *testing.T, content []byte) *os.File {
	t.Helper()
	path := filepath.Join(t.TempDir(), "input")
	require.NoError(t, os.WriteFile(path, content, 0o600))
	file, err := os.Open(path)
	require.NoError(t, err)
	t.Cleanup(func() { _ = file.Close() }) //nolint:errcheck // ownership tests may already have closed it
	return file
}
