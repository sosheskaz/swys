package commandio

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"

	"github.com/sosheskaz/swys/cmd/internal/cli/settings"
	"github.com/sosheskaz/swys/internal/contextio"
	"github.com/sosheskaz/swys/internal/securefile"
)

// ErrOutputIsDirectory identifies a directory selected as an output file.
var (
	ErrOutputIsDirectory         = errors.New("output is a directory")
	ErrModeRequiresRegularOutput = errors.New("--mode requires a regular file output")
)

// OutputOptions controls output permissions and sensitive-file handling.
type OutputOptions struct {
	Mode      *os.FileMode
	Sensitive bool
}

// OutputFile holds the opened destination so identity checks and subsequent
// permission changes, truncation, and writes all operate on the same file.
type OutputFile struct {
	*os.File
	Info os.FileInfo
	mode *os.FileMode
}

// OpenOutput opens or creates a destination without changing existing contents
// or permissions. The caller must call BeginWrite before writing, and close it.
func OpenOutput(ctx context.Context, outputPath string, options OutputOptions) (*OutputFile, error) {
	return openOutput(ctx, outputPath, options, false)
}

func inspectOutput(outputPath string, options OutputOptions) (os.FileInfo, error) {
	info, err := os.Stat(outputPath)
	switch {
	case err != nil:
		return nil, fmt.Errorf("inspect output %q: %w", outputPath, err)
	case info.IsDir():
		return nil, fmt.Errorf("%w: %q", ErrOutputIsDirectory, outputPath)
	case options.Mode != nil && !info.Mode().IsRegular():
		return nil, fmt.Errorf("%w: %q is not a regular file", ErrModeRequiresRegularOutput, outputPath)
	}
	return info, nil
}

func openOutput(ctx context.Context, outputPath string, options OutputOptions, deferred bool) (*OutputFile, error) {
	output, err := contextio.OpenFile(ctx, func() (*os.File, error) {
		info, err := inspectOutput(outputPath, options)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
		if deferred && !options.Sensitive && info != nil && info.Mode()&os.ModeNamedPipe != 0 {
			return openStreamFIFO(ctx, outputPath)
		}
		return openOutputFile(outputPath, options)
	})
	if err != nil {
		return nil, err
	}
	info, err := output.Stat()
	if err != nil {
		return nil, errors.Join(fmt.Errorf("inspect opened output %q: %w", outputPath, err), output.Close())
	}
	if err := settings.CheckOutput(ctx, info, outputPath); err != nil {
		return nil, errors.Join(err, output.Close())
	}
	if options.Mode != nil && !info.Mode().IsRegular() {
		return nil, errors.Join(fmt.Errorf("%w: %q is not a regular file", ErrModeRequiresRegularOutput, outputPath), output.Close())
	}
	return &OutputFile{File: output, Info: info, mode: options.Mode}, nil
}

// BeginWrite applies the requested mode and clears a regular destination.
func (output *OutputFile) BeginWrite() error {
	if output.mode != nil {
		if err := output.Chmod(*output.mode); err != nil {
			return fmt.Errorf("set output %q permissions: %w", output.Name(), err)
		}
	}
	if output.Info.Mode().IsRegular() {
		if err := output.Truncate(0); err != nil {
			return fmt.Errorf("truncate output %q: %w", output.Name(), err)
		}
	}
	return nil
}

// openCommandDestination returns the opened identity and the writer that owns
// its close. On Unix a deferred FIFO writer also forwards the operation deadline.
func openCommandDestination(ctx context.Context, setup *ioSetup) (*OutputFile, io.WriteCloser, error) {
	opened, err := openOutput(ctx, setup.outputPath, setup.outputOptions, setup.deferred)
	if err != nil {
		return nil, nil, err
	}
	file := opened.File
	if !setup.deferred || opened.Info.Mode()&os.ModeNamedPipe == 0 {
		return opened, file, nil
	}
	writer, err := streamFIFOWriter(ctx, file)
	if err != nil {
		return nil, nil, errors.Join(err, file.Close())
	}
	return opened, writer, nil
}

func openOutputFile(outputPath string, options OutputOptions) (*os.File, error) {
	if options.Sensitive && options.Mode == nil {
		output, err := securefile.OpenOrCreateOwnerOnly(outputPath)
		if errors.Is(err, securefile.ErrNotOwnerOnly) {
			remediation := "secure or remove the destination"
			if runtime.GOOS != "windows" {
				remediation += ", or use --mode for a regular file"
			}
			return nil, fmt.Errorf("refuse sensitive output %q: %w; %s", outputPath, err, remediation)
		}
		if err != nil {
			return nil, fmt.Errorf("open output %q: %w", outputPath, err)
		}
		return output, nil
	}
	output, err := os.OpenFile(outputPath, os.O_WRONLY|os.O_CREATE, 0o600) //nolint:gosec // explicit user-selected CLI path
	if err != nil {
		return nil, fmt.Errorf("open output %q: %w", outputPath, err)
	}
	return output, nil
}
