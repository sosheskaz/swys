package cert_test

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	rootcmd "github.com/sosheskaz/swys/cmd"
)

func TestKeyTargetCompletionDescriptions(t *testing.T) {
	t.Parallel()

	public := keyCompletionLines(t, "cert", "key-public", "--to", "")
	require.Equal(t, []string{
		"openssh\tOpenSSH public key",
		"pkix-der\tPKIX public key in binary DER",
		"pkix-pem\tPKIX public key in PEM",
		":4",
	}, public)

	convert := keyCompletionLines(t, "cert", "key-convert", "--to", "")
	for _, want := range []string{
		"pkcs8-pem\tPKCS #8 private key in PEM",
		"sec1-der\tSEC 1 EC private key in binary DER",
	} {
		assert.Contains(t, convert, want, "conversion target completions = %q", convert)
	}
}

func TestKeyCompletionFileDirectives(t *testing.T) {
	t.Parallel()

	for _, path := range [][]string{
		{"cert", "key-public", ""},
		{"cert", "key-inspect", ""},
		{"cert", "key-convert", ""},
	} {
		lines := keyCompletionLines(t, path...)
		assert.Equal(t, ":4", lines[len(lines)-1], "completion %q directive", path)
	}

	for _, path := range [][]string{
		{"cert", "key-public", "--input", ""},
		{"cert", "key-public", "--output", ""},
	} {
		lines := keyCompletionLines(t, path...)
		assert.Equal(t, ":0", lines[len(lines)-1], "completion %q directive", path)
	}
}

func keyCompletionLines(t *testing.T, args ...string) []string {
	t.Helper()
	stdout, _, err := executeRootCommandStreams(t, rootcmd.NewCommandWithCompletions(), append([]string{"__complete"}, args...)...)
	require.NoError(t, err)
	return strings.Split(strings.TrimSpace(stdout), "\n")
}
