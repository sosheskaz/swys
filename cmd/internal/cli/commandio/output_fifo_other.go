//go:build !unix

package commandio

import (
	"context"
	"fmt"
	"os"
)

func openStreamFIFO(_ context.Context, path string) (*os.File, error) {
	file, err := os.OpenFile(path, os.O_WRONLY, 0) //nolint:gosec // explicit CLI output path
	if err != nil {
		return nil, fmt.Errorf("open output pipe %q: %w", path, err)
	}
	return file, nil
}
