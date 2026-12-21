package config

import (
	"bytes"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"
)

func TestConfirmEdit(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		input            string
		defaultYes, want bool
	}{
		{"\n", true, true},
		{"\r\n", false, false},
		{"maybe\n YES \n", false, true},
		{"n\n", true, false},
		{"", true, false}, // EOF never accepts the default.
	} {
		c := &cobra.Command{}
		c.SetContext(t.Context())
		c.SetIn(strings.NewReader(tc.input))
		var diagnostics bytes.Buffer
		c.SetErr(&diagnostics)
		err := confirmEdit(c, "Apply? ", tc.defaultYes)
		if tc.want {
			require.NoError(t, err, "answer %q", tc.input)
		} else {
			require.ErrorIs(t, err, errNotSaved, "answer %q", tc.input)
		}
		require.Contains(t, diagnostics.String(), "Apply? ")
	}
}
