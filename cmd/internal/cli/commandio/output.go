package commandio

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"time"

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

// OpenOutput validates the selected path before opening it, then streams
// directly to the file. Stat follows symlinks like shell redirection.
func OpenOutput(outputPath string, options OutputOptions) (*os.File, error) {
	return openOutput(context.Background(), outputPath, options, false)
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

func openOutput(ctx context.Context, outputPath string, options OutputOptions, deferred bool) (*os.File, error) {
	info, err := inspectOutput(outputPath, options)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	var output *os.File
	if deferred && !options.Sensitive && info != nil && info.Mode()&os.ModeNamedPipe != 0 {
		output, err = openStreamFIFO(ctx, outputPath)
	} else {
		output, err = openOutputFile(outputPath, options)
	}
	if err != nil {
		return nil, err
	}
	fail := func(err error) (*os.File, error) { return nil, errors.Join(err, output.Close()) }
	info, err = output.Stat()
	if err != nil {
		return fail(fmt.Errorf("inspect opened output %q: %w", outputPath, err))
	}
	if options.Mode != nil {
		if !info.Mode().IsRegular() {
			return fail(fmt.Errorf("%w: %q is not a regular file", ErrModeRequiresRegularOutput, outputPath))
		}
		if err := output.Chmod(*options.Mode); err != nil {
			return fail(fmt.Errorf("set output %q permissions: %w", outputPath, err))
		}
	}
	if info.Mode().IsRegular() {
		if err := output.Truncate(0); err != nil {
			return fail(fmt.Errorf("truncate output %q: %w", outputPath, err))
		}
	}
	return output, nil
}

func openCommandDestination(ctx context.Context, setup ioSetup) (io.WriteCloser, error) {
	file, err := contextio.OpenFile(ctx, func() (*os.File, error) {
		return openOutput(ctx, setup.outputPath, setup.outputOptions, setup.deferred)
	})
	if err != nil {
		return nil, err
	}
	if !setup.deferred {
		return file, nil
	}
	info, err := file.Stat()
	if err != nil {
		return nil, errors.Join(err, file.Close())
	}
	if info.Mode()&os.ModeNamedPipe == 0 {
		return file, nil
	}
	if err := file.SetWriteDeadline(time.Time{}); err != nil {
		return nil, errors.Join(fmt.Errorf("prepare FIFO write deadline: %w", err), file.Close())
	}
	return &streamFIFO{file: file, ctx: ctx, stop: context.AfterFunc(ctx, func() {
		_ = file.SetWriteDeadline(time.Now()) //nolint:errcheck // the owned descriptor supports deadlines until closed
	})}, nil
}

type streamFIFO struct {
	file *os.File
	ctx  context.Context //nolint:containedctx // io.Writer has no context argument.
	stop func() bool
}

func (fifo *streamFIFO) Write(data []byte) (int, error) {
	if err := context.Cause(fifo.ctx); err != nil {
		return 0, fmt.Errorf("write output FIFO: %w", err)
	}
	n, err := fifo.file.Write(data)
	if err != nil && fifo.ctx.Err() != nil {
		return n, fmt.Errorf("write output FIFO: %w", context.Cause(fifo.ctx))
	}
	return n, err //nolint:wrapcheck // the response writer adds operation context
}

// Close stops deadline forwarding and releases the owned FIFO.
func (fifo *streamFIFO) Close() error {
	fifo.stop()
	return fifo.file.Close() //nolint:wrapcheck // preserve the destination close error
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
