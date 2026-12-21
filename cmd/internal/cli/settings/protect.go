package settings

import (
	"context"
	"errors"
	"fmt"
	"os"

	"github.com/spf13/cobra"
)

// ErrConfigOutput identifies a destination that would overwrite loaded defaults.
var ErrConfigOutput = errors.New("output refers to the configuration file")

type configIdentityKey struct{}

// Check known aliases before payload I/O, and retain the identity for the
// opened-file check in case a destination changes during input preparation.
func protectConfig(cmd *cobra.Command, path string) error {
	var configInfo os.FileInfo
	for _, name := range []string{"output", "public-out"} {
		flag := cmd.Flags().Lookup(name)
		if flag == nil {
			continue
		}
		dest := flag.Value.String()
		if dest == "" || dest == "-" {
			continue
		}
		if configInfo == nil {
			info, err := os.Stat(path)
			if err != nil {
				return fmt.Errorf("inspect configuration file %q: %w", path, err)
			}
			configInfo = info
		}
		info, err := os.Stat(dest)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return fmt.Errorf("inspect --%s %q: %w", name, dest, err)
		}
		if os.SameFile(configInfo, info) {
			return fmt.Errorf("%w: --%s %q", ErrConfigOutput, name, dest)
		}
	}
	if configInfo != nil {
		cmd.SetContext(context.WithValue(cmd.Context(), configIdentityKey{}, configInfo))
	}
	return nil
}

// CheckOutput verifies the opened file before changing its mode or contents.
func CheckOutput(ctx context.Context, info os.FileInfo, path string) error {
	if ctx == nil {
		return nil
	}
	if loaded, ok := ctx.Value(configIdentityKey{}).(os.FileInfo); ok && os.SameFile(loaded, info) {
		return fmt.Errorf("%w: %q", ErrConfigOutput, path)
	}
	return nil
}
