package config

import (
	"errors"
	"fmt"

	"golang.org/x/sys/windows"
)

var errMissingEditor = errors.New("expected an editor executable")

func parseEditor(value string) ([]string, error) {
	// Windows path separators and UNC prefixes are literal backslashes.
	args, err := windows.DecomposeCommandLine(value)
	if err != nil {
		return nil, fmt.Errorf("parse Windows editor command: %w", err)
	}
	if len(args) == 0 || args[0] == "" {
		return nil, errMissingEditor
	}
	return args, nil
}
