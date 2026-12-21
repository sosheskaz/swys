//go:build !windows

package config

import "github.com/sosheskaz/swys/cmd/internal/cli/argv"

func parseEditor(value string) ([]string, error) {
	return argv.Parse(value)
}
