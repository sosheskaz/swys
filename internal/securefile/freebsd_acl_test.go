package securefile

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestFreeBSDFIFOACLProtectsDataAndControlOfPermissions(t *testing.T) {
	t.Parallel()
	// Mode-derived 0600 ACLs permit the owner to read/write data and everyone
	// to inspect metadata. A named user does not participate in the mode bits.
	owner := freeBSDACE{tag: 1, permissions: 0x0018, entryType: 0x0100}
	metadata := freeBSDACE{tag: 0x40, permissions: 0x9240, entryType: 0x0100}
	for _, test := range []struct {
		name    string
		entry   freeBSDACE
		allowed bool
	}{
		{"deny data to a named group", freeBSDACE{tag: 8, permissions: 8, entryType: 0x0200}, true},
		{"allow data to a named user", freeBSDACE{tag: 2, permissions: 8, entryType: 0x0100}, false},
		{"allow a group to change the ACL", freeBSDACE{tag: 4, permissions: 0x2000, entryType: 0x0100}, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			acl := freeBSDACL{maxCount: freeBSDMaxACLEntries, count: 3}
			copy(acl.entries[:], []freeBSDACE{test.entry, owner, metadata})
			err := acl.checkOwnerOnly()
			if test.allowed {
				require.NoError(t, err)
			} else {
				require.ErrorIs(t, err, ErrNotOwnerOnly)
			}
		})
	}
}

func TestFreeBSDReplacementACLIncludesPrincipalAndInheritanceFlags(t *testing.T) {
	t.Parallel()
	var source freeBSDACL
	source.count = 1
	source.entries[0] = freeBSDACE{tag: 2, identity: 1001, permissions: 8, entryType: freeBSDAllow}
	staged := source
	require.True(t, source.sameEntries(&staged))
	staged.entries[0].identity++
	require.False(t, source.sameEntries(&staged))
	staged = source
	staged.entries[0].flags++
	require.False(t, source.sameEntries(&staged))
}
