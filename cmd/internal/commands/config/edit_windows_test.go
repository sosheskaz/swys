package config

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestWindowsEditorPaths(t *testing.T) {
	t.Parallel()
	for _, executable := range []string{`C:\Windows\System32\notepad.exe`, `\\server\shared tools\editor.exe`} {
		command := executable
		if executable[0] == '\\' {
			command = `"` + executable + `"`
		}
		args, err := parseEditor(command + " --wait")
		require.NoError(t, err)
		require.Equal(t, []string{executable, "--wait"}, args)
	}
}
