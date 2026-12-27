//go:build !freebsd

package config

import (
	"io/fs"
	"os"
)

type accessSnapshot struct{}

func inspectAccess(*os.File) (accessSnapshot, error) { return accessSnapshot{}, nil }

func (old snapshot) matches(info fs.FileInfo, _ accessSnapshot) bool {
	return unchanged(old.info, info)
}
