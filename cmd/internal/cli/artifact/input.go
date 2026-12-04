// Package artifact bounds in-memory CLI artifacts and detects aliased file paths.
package artifact

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/sosheskaz/swys/cmd/internal/cli/encoding"
	"github.com/sosheskaz/swys/internal/contextio"
)

// Artifact limits bound key and certificate parsing before output is opened.
const (
	MaxKeyBytes         int64 = 1 << 20
	MaxCertificateBytes int64 = 16 << 20
	MaxAESKeyBytes      int64 = 32
)

// ErrTooLarge identifies an artifact rejected before parsing for exceeding its limit.
var ErrTooLarge = errors.New("artifact exceeds size limit")

// Read consumes at most limit+1 bytes and rejects oversized input without returning partial data.
func Read(input io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(input, limit+1))
	if err != nil {
		return nil, fmt.Errorf("read artifact: %w", err)
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%w (%d bytes)", ErrTooLarge, limit)
	}
	return data, nil
}

// ReadFile applies Read's bound and closes the file, preserving read and close errors.
func ReadFile(path string, limit int64) ([]byte, error) {
	return ReadFileContext(context.Background(), path, limit)
}

// ReadFileContext reads a bounded artifact from a literal file path, including "-".
func ReadFileContext(ctx context.Context, path string, limit int64) ([]byte, error) {
	return readEncodedFile(ctx, path, func(input io.Reader) io.Reader { return input }, limit)
}

// ReadEncodedSource decodes a selected file or borrowed stream before applying the decoded-byte limit.
// An exact dash selects input; other paths, including ./-, name files.
func ReadEncodedSource(ctx context.Context, input io.Reader, path string, decoder encoding.InputDecoder, limit int64) ([]byte, error) {
	if path == "-" {
		readContext, cancel := context.WithCancel(ctx)
		defer cancel()
		return Read(decoder(contextio.NewReader(readContext, input)), limit)
	}
	return readEncodedFile(ctx, path, decoder, limit)
}

func readEncodedFile(ctx context.Context, path string, decoder encoding.InputDecoder, limit int64) ([]byte, error) {
	file, err := contextio.OpenFile(ctx, func() (*os.File, error) {
		return os.Open(path) //nolint:gosec // explicitly selected CLI artifact
	})
	if err != nil {
		return nil, fmt.Errorf("open artifact: %w", err)
	}
	owned, err := contextio.NewOwnedFileReader(ctx, file)
	if err != nil {
		return nil, fmt.Errorf("prepare artifact input: %w", err)
	}
	data, readErr := Read(decoder(owned), limit)
	if err := errors.Join(readErr, owned.Close()); err != nil {
		return nil, err
	}
	return data, nil
}
