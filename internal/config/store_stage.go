//go:build !windows && !darwin

package config

import (
	"fmt"
	"os"
)

func newStage(dir string) (*os.File, error) {
	file, err := os.CreateTemp(dir, ".swys-*.tmp")
	if err != nil {
		return nil, fmt.Errorf("create private file: %w", err)
	}
	return file, nil
}
