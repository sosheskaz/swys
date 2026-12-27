package cmd

import (
	"bytes"
	"strings"
	"testing"

	"github.com/spf13/pflag"
	"github.com/stretchr/testify/require"

	"github.com/sosheskaz/swys/cmd/internal/cli/commandio"
	"github.com/sosheskaz/swys/cmd/internal/cli/help"
)

func TestSettingsRegistry(t *testing.T) {
	t.Parallel()
	lifecycle := commandio.NewLifecycle()
	root := assembleRootCommand(defaultDNSDependencies(), help.DefaultDependencies(), lifecycle)
	require.NoError(t, lifecycle.Settings.CheckRegistry())
	root.PersistentFlags().VisitAll(func(f *pflag.Flag) {
		switch f.Name {
		case "style": // Registered as global.style.
		case "input", "output", "mode", "config", "no-config": // Explicit only.
		default:
			t.Errorf("unclassified root flag --%s", f.Name)
		}
	})
}

func TestReferenceHelpRestoresFlagMetadata(t *testing.T) {
	t.Parallel()
	root := NewCommandWithCompletions()
	command, _, err := root.Find([]string{"http"})
	require.NoError(t, err)
	var out bytes.Buffer
	root.SetOut(&out)
	follow := command.Flag("follow")
	style := root.PersistentFlags().Lookup("style")
	usage, styleUsage := follow.Usage, style.Usage
	for range 2 {
		out.Reset()
		require.NoError(t, command.Help())
		require.Equal(t, 1, strings.Count(out.String(), "Config: http.follow\n"))
		require.Equal(t, usage, follow.Usage)
		require.Equal(t, "true", follow.DefValue)
		require.Equal(t, styleUsage, style.Usage)
		require.Equal(t, "auto", style.DefValue)
	}
}
