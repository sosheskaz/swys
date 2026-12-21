package securefile

import "os"

// MatchingACL reports whether a staged replacement can preserve access. Reject
// any extended ACL, including deny entries that owner-only checks could miss.
func MatchingACL(source, staged *os.File) (bool, error) {
	for _, f := range []*os.File{source, staged} {
		present, err := hasDarwinExtendedACL(f)
		if err != nil || present {
			return false, err
		}
	}
	return true, nil
}
