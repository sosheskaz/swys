package cmd

import (
	"context"
	"embed"
	"errors"
	"fmt"
	"os"
	"slices"

	"github.com/spf13/cobra"

	"github.com/sosheskaz/swys/cmd/internal/cli/commandio"
	"github.com/sosheskaz/swys/cmd/internal/cli/flagcompletion"
	"github.com/sosheskaz/swys/cmd/internal/cli/help"
	"github.com/sosheskaz/swys/cmd/internal/cli/interrupt"
	"github.com/sosheskaz/swys/cmd/internal/cli/presentation"
	"github.com/sosheskaz/swys/cmd/internal/commands/aes"
	"github.com/sosheskaz/swys/cmd/internal/commands/cert"
	"github.com/sosheskaz/swys/cmd/internal/commands/config"
	"github.com/sosheskaz/swys/cmd/internal/commands/crpc"
	"github.com/sosheskaz/swys/cmd/internal/commands/dns"
	grpccommand "github.com/sosheskaz/swys/cmd/internal/commands/grpc"
	"github.com/sosheskaz/swys/cmd/internal/commands/hash"
	"github.com/sosheskaz/swys/cmd/internal/commands/http"
	"github.com/sosheskaz/swys/cmd/internal/commands/net"
	"github.com/sosheskaz/swys/cmd/internal/commands/skill"
	"github.com/sosheskaz/swys/internal/dnsquery"
	"github.com/sosheskaz/swys/internal/version"
)

//go:embed guides
var rootGuideFiles embed.FS

const versionFlagName = "version"

func newRootCmd() *cobra.Command {
	return newRootCmdWithDNSDependencies(defaultDNSDependencies())
}

func defaultDNSDependencies() dnsquery.Dependencies {
	return dnsquery.DefaultDependencies()
}

// NewCommand constructs a fresh command tree for execution. Use
// [NewCommandWithCompletions] when an embedding needs custom flag completion.
func NewCommand() *cobra.Command {
	return buildRootCommand(defaultDNSDependencies(), help.DefaultDependencies(), false, true)
}

// NewCommandWithoutConfig builds a command tree that ignores ambient SwYS
// settings. An explicit --config path still selects a file.
func NewCommandWithoutConfig() *cobra.Command {
	return newRootCmd()
}

// NewCommandWithCompletions constructs a fresh tree and registers its custom
// flag completions with Cobra. Cobra retains each registered tree for the
// lifetime of the process. Prefer [NewCommand] for short-lived execution trees.
func NewCommandWithCompletions() *cobra.Command {
	return buildRootCommand(defaultDNSDependencies(), help.DefaultDependencies(), flagcompletion.Enabled, true)
}

func newRootCmdWithDNSDependencies(dnsDeps dnsquery.Dependencies) *cobra.Command {
	return newRootCmdWithGuideDependencies(dnsDeps, help.DefaultDependencies())
}

func newRootCmdWithGuideDependencies(dnsDeps dnsquery.Dependencies, guideDeps help.Dependencies) *cobra.Command {
	return buildRootCommand(dnsDeps, guideDeps, false, false)
}

func buildRootCommand(dnsDeps dnsquery.Dependencies, guideDeps help.Dependencies, completions flagcompletion.Mode, ambient bool) *cobra.Command {
	lifecycle := commandio.NewLifecycle()
	lifecycle.FlagCompletions = completions
	if !ambient {
		lifecycle.Settings.WithoutAmbient()
	}
	return assembleRootCommand(dnsDeps, guideDeps, lifecycle)
}

func assembleRootCommand(dnsDeps dnsquery.Dependencies, guideDeps help.Dependencies, lifecycle *commandio.Lifecycle) *cobra.Command {
	completions := lifecycle.FlagCompletions
	rootCmd := &cobra.Command{
		Annotations:   completions.Annotations(),
		Use:           "swys",
		Short:         "SwYS — A sysadmin's Swiss Army knife.",
		Version:       version.Get().String(),
		SilenceErrors: true,
		SilenceUsage:  true,
		PersistentPreRunE: func(cmd *cobra.Command, args []string) error {
			if prepareQuietCompletion(cmd, args) {
				return nil
			}
			if help.IsGuideCommand(cmd) {
				lifecycle.PrepareCompletion(cmd, args)
				return nil
			}
			return lifecycle.PreRun(cmd, args)
		},
		PersistentPostRunE: func(cmd *cobra.Command, _ []string) error {
			return commandio.Close(cmd)
		},
	}
	rootCmd.Flags().BoolP(versionFlagName, "V", false, "version for "+rootCmd.DisplayName())
	if err := rootCmd.Flags().SetAnnotation(versionFlagName, cobra.FlagSetByCobraAnnotation, []string{"true"}); err != nil {
		panic(err)
	}
	commandio.AddRootFlags(rootCmd)
	httpCmd := http.NewCommand(lifecycle)
	rootCmd.AddCommand(
		aes.NewCommand(lifecycle), cert.NewCommand(lifecycle),
		hash.NewCommand(lifecycle), net.NewCommand(lifecycle), httpCmd,
		dns.NewCommand(lifecycle, dnsDeps), grpccommand.NewCommand(lifecycle),
		crpc.NewCommand(lifecycle),
		skill.NewCommand(lifecycle),
	)
	bindSettings(rootCmd, lifecycle)
	rootCmd.AddCommand(config.NewCommand(lifecycle))
	http.RegisterBodyCompletionGroups(httpCmd)
	configureCompletionGeneration(rootCmd)
	help.Configure(rootCmd, guideDeps, func(command *cobra.Command, render func()) {
		presentReferenceHelp(lifecycle, command, render)
	})
	registerSharedCompletions(rootCmd, lifecycle)
	if err := help.RegisterGuides(rootCmd, rootGuideFiles); err != nil {
		panic(err)
	}
	return rootCmd
}

func bindSettings(root *cobra.Command, lifecycle *commandio.Lifecycle) {
	for _, c := range root.Commands() {
		if c.HasSubCommands() {
			bindSettings(c, lifecycle)
			continue
		}
		if _, registered := lifecycle.Behavior(c); registered {
			lifecycle.Settings.Bind(c)
		}
	}
}

func presentReferenceHelp(lifecycle *commandio.Lifecycle, command *cobra.Command, referenceHelp func()) {
	net.ReferenceHelp(command, func() { lifecycle.ReferenceHelp(command, referenceHelp) })
}

// Match Cobra's hidden completion command before opting a standalone invocation
// into its process-wide registry. The request name can also be an ordinary
// operand or flag value.
func newCLICommand(args []string) *cobra.Command {
	if flagcompletion.IsRequest(args) {
		return NewCommandWithCompletions()
	}
	root := NewCommand()
	if !slices.Contains(args, cobra.ShellCompRequestCmd) && !slices.Contains(args, cobra.ShellCompNoDescRequestCmd) {
		return root
	}
	request := &cobra.Command{
		Use: cobra.ShellCompRequestCmd, Aliases: []string{cobra.ShellCompNoDescRequestCmd},
		Hidden: true, DisableFlagParsing: true,
	}
	root.AddCommand(request)
	target, _, err := root.Find(args)
	root.RemoveCommand(request)
	if err == nil && target == request {
		return NewCommandWithCompletions()
	}
	return root
}

// Execute runs the root command.
func Execute() error {
	return executeCommand(newCLICommand(os.Args[1:]))
}

// ExecuteContext runs the root command with ctx. A run that a signal from
// WithInterrupt cuts short returns an error that ExitCode maps to 128+signal.
func ExecuteContext(ctx context.Context) error {
	return executeContext(ctx, newCLICommand(os.Args[1:])) //nolint:contextcheck // cobra hands ctx to commands through the root
}

func executeContext(ctx context.Context, root *cobra.Command) error {
	root.SetContext(ctx)
	return interrupt.Attribute(ctx, executeCommand(root))
}

func executeCommand(root *cobra.Command) error {
	return commandio.Execute(root)
}

// ExecuteContextWithDiagnostics runs the binary's command and reports its final error.
// ExecuteContext remains silent for callers that own their error presentation.
//
//nolint:contextcheck // Cobra owns the command context and passes it to handlers after SetContext.
func ExecuteContextWithDiagnostics(ctx context.Context) error {
	root := newCLICommand(os.Args[1:])
	root.SetContext(ctx)
	return executeCommandWithDiagnostics(root)
}

func executeCommandWithDiagnostics(root *cobra.Command) error {
	ctx := root.Context()
	command, runErr := root.ExecuteC()
	if runErr != nil && command == root && root.CalledAs() == "" {
		runErr = presentation.CommandLookupError{Err: runErr}
	}
	err := errors.Join(runErr, commandio.Close(command))
	if err == nil {
		return nil
	}
	err = interrupt.Attribute(ctx, fmt.Errorf("execute command: %w", err))
	if command == nil {
		command = root
	}
	return errors.Join(err, presentation.WriteError(command, err))
}
