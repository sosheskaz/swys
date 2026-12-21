package securefile

import (
	"fmt"
	"slices"
)

// struct acl and struct acl_entry from FreeBSD sys/acl.h. The kernel checks
// acl_maxcnt before copying the fixed-size structure to the caller.
const freeBSDMaxACLEntries = 254

type freeBSDACL struct {
	maxCount uint32
	count    uint32
	_        [4]uint32
	entries  [freeBSDMaxACLEntries]freeBSDACE
}

type freeBSDACE struct {
	tag         uint32
	identity    uint32 // numeric user or group ID
	permissions uint32
	entryType   uint16
	flags       uint16 // inheritance flags
}

const (
	freeBSDOwnerObj = 0x0001
	freeBSDAllow    = 0x0100
	freeBSDDeny     = 0x0200
	// FreeBSD mode-derived ACLs grant everyone read_named_attrs,
	// read_attributes, read_acl and synchronize, including for a 0600 FIFO.
	freeBSDReadMetadata = 0x0040 | 0x0200 | 0x1000 | 0x8000
)

func (acl *freeBSDACL) checkOwnerOnly() error {
	if acl.count == 0 || acl.count > freeBSDMaxACLEntries {
		return fmt.Errorf("%w: invalid NFSv4 ACL entry count", ErrNotOwnerOnly)
	}
	for _, entry := range acl.entries[:acl.count] {
		switch entry.entryType {
		case freeBSDDeny:
		case freeBSDAllow:
			if entry.tag != freeBSDOwnerObj && entry.permissions&^freeBSDReadMetadata != 0 {
				return fmt.Errorf("%w: FIFO NFSv4 ACL grants access beyond owner mode bits", ErrNotOwnerOnly)
			}
		default:
			return fmt.Errorf("%w: unrecognized NFSv4 ACL entry type", ErrNotOwnerOnly)
		}
	}
	return nil
}

func (acl *freeBSDACL) sameEntries(other *freeBSDACL) bool {
	return acl.count > 0 && acl.count <= freeBSDMaxACLEntries && acl.count == other.count &&
		slices.Equal(acl.entries[:acl.count], other.entries[:other.count])
}
