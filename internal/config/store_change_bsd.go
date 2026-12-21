//go:build darwin || freebsd

package config

import (
	"io/fs"
	"syscall"
)

// ACL changes can leave file identity, mode, contents and mtime intact.
func sameMetadata(before, after fs.FileInfo) bool {
	a, ok := before.Sys().(*syscall.Stat_t)
	b, valid := after.Sys().(*syscall.Stat_t)
	return ok && valid && a.Ctimespec == b.Ctimespec
}
