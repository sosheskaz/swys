package commandio

import (
	"context"
	"errors"
	"fmt"
	"os"

	"github.com/sosheskaz/swys/internal/contextio"
)

// ErrSameInputOutput identifies two paths that name the same file.
var ErrSameInputOutput = errors.New("input and output refer to the same file")

// NormalizeMainStreamPath treats an exact dash as the configured stdin or stdout.
func NormalizeMainStreamPath(path string) string {
	if path == "-" {
		return ""
	}
	return path
}

// OpenInput opens a selected file without blocking context cancellation.
func OpenInput(ctx context.Context, path string) (*os.File, error) {
	return contextio.OpenFile(ctx, func() (*os.File, error) {
		file, err := os.Open(path) //nolint:gosec // explicit user-selected CLI path
		if err != nil {
			return nil, fmt.Errorf("open %q for reading: %w", path, err)
		}
		return file, nil
	})
}

// OpenPreparedInput opens a request file during BeforeIO and protects that
// actual file from being selected as the command's output.
func OpenPreparedInput(ctx context.Context, path string) (*os.File, error) {
	file, err := OpenInput(ctx, path)
	if err != nil {
		return nil, err
	}
	if err := ProtectPreparedInput(ctx, file); err != nil {
		return nil, errors.Join(err, file.Close())
	}
	return file, nil
}

// ProtectPreparedInput records an already-open request file during BeforeIO.
// The caller retains ownership of the file.
func ProtectPreparedInput(ctx context.Context, file *os.File) error {
	if ctx == nil {
		return nil
	}
	if setup, ok := ctx.Value(preparedInputKey{}).(*ioSetup); ok {
		return setup.protectInput(file)
	}
	return nil
}

// RejectSameFile prevents truncation of an input selected as output.
func RejectSameFile(inputPath, outputPath string) error {
	if inputPath == "" || outputPath == "" {
		return nil
	}
	inputInfo, err := os.Stat(inputPath)
	if err != nil {
		return fmt.Errorf("stat input %q: %w", inputPath, err)
	}
	return rejectSameExistingOutput(inputInfo, outputPath)
}

func rejectSameExistingOutput(inputInfo os.FileInfo, outputPath string) error {
	outputInfo, err := os.Stat(outputPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("stat output %q: %w", outputPath, err)
	}
	return rejectSameOpenedOutput(inputInfo, outputInfo, outputPath)
}

func rejectSameOpenedOutput(input, output os.FileInfo, outputPath string) error {
	if os.SameFile(input, output) {
		return fmt.Errorf("%w: %q", ErrSameInputOutput, outputPath)
	}
	return nil
}
