package cmd

import (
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
