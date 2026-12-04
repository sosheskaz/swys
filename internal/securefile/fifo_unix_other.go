//go:build !darwin && !freebsd && !windows

package securefile

import "os"

// Group mode bits also bound the effective permissions of POSIX ACL entries.
func checkFIFOAccess(_ *os.File) (bool, error) {
	return true, nil
}
