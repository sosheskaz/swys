package testcmd

import (
	"github.com/spf13/cobra"

	"github.com/sosheskaz/swys/cmd/internal/cli/commandio"
	"github.com/sosheskaz/swys/cmd/internal/cli/flagcompletion"
	"github.com/sosheskaz/swys/cmd/internal/commands/dns"
	"github.com/sosheskaz/swys/internal/dnsquery"
)

// NewDNSRoot mounts an injected DNS command with the same global flags and
// lifecycle used by the production root.
func NewDNSRoot(dependencies dnsquery.Dependencies) *cobra.Command {
	return newDNSRoot(dependencies, false)
}

// NewDNSCompletionRoot installs native flag completions for injected DNS fixtures.
func NewDNSCompletionRoot(dependencies dnsquery.Dependencies) *cobra.Command {
	return newDNSRoot(dependencies, flagcompletion.Enabled)
}

func newDNSRoot(dependencies dnsquery.Dependencies, completions flagcompletion.Mode) *cobra.Command {
	lifecycle := commandio.NewLifecycle()
	lifecycle.FlagCompletions = completions
	root := &cobra.Command{
		Annotations:   completions.Annotations(),
		Use:           "swys",
		SilenceErrors: true,
		SilenceUsage:  true,
		PersistentPreRunE: func(command *cobra.Command, args []string) error {
			return lifecycle.PreRun(command, args)
		},
		PersistentPostRunE: func(command *cobra.Command, _ []string) error {
			return commandio.Close(command)
		},
	}
	commandio.AddRootFlags(root)
	root.AddCommand(dns.NewCommand(lifecycle, dependencies))
	return root
}
