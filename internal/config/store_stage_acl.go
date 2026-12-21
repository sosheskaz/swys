//go:build darwin || windows

package config

import (
	"crypto/rand"
	"os"
	"path/filepath"

	"github.com/sosheskaz/swys/internal/securefile"
)

// A 0600 mode alone cannot prevent inheritance of a parent directory's ACL.
func newStage(dir string) (*os.File, error) {
	return securefile.OpenOrCreateOwnerOnly(filepath.Join(dir, ".swys-"+rand.Text()+".tmp"))
}
