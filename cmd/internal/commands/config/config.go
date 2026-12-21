// Package config implements the SwYS configuration management commands.
package config

import (
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/spf13/cobra"

	"github.com/sosheskaz/swys/cmd/internal/cli/commandio"
	"github.com/sosheskaz/swys/cmd/internal/cli/help"
	"github.com/sosheskaz/swys/cmd/internal/cli/presentation"
	"github.com/sosheskaz/swys/cmd/internal/cli/settings"
	"github.com/sosheskaz/swys/internal/textdisplay"
)

//go:embed guides
var guides embed.FS

const (
	formatPlain = "plain"
	formatJSON  = "json"
)

var errFormat = errors.New("config --format must be text, plain or json")

// NewCommand binds configuration inspection and edits to the current command tree.
func NewCommand(lifecycle *commandio.Lifecycle) *cobra.Command {
	manager := lifecycle.Settings
	group := &cobra.Command{Use: "config", Short: "Inspect and edit SwYS defaults"}
	help.ConfigureBranch(group)
	path := &cobra.Command{
		Use: "path", Short: "Print the selected configuration file path", Args: cobra.NoArgs,
		ValidArgsFunction: cobra.NoFileCompletions,
		RunE: func(cmd *cobra.Command, _ []string) error {
			filename, err := manager.Path(cmd)
			if err != nil {
				return err
			}
			return writeLine(cmd, filename)
		},
	}
	commandio.AddShape(path, "config-path")
	set := &cobra.Command{
		Use: "set KEY VALUE", Short: "Write one default to the configuration file", Args: cobra.ExactArgs(2),
		ValidArgsFunction: complete(manager, true),
		RunE: func(cmd *cobra.Command, args []string) error {
			return manager.Set(cmd, args[0], args[1])
		},
	}
	unset := &cobra.Command{
		Use: "unset KEY", Short: "Remove one default from the configuration file", Args: cobra.ExactArgs(1),
		ValidArgsFunction: complete(manager, false),
		RunE: func(cmd *cobra.Command, args []string) error {
			return manager.Unset(cmd, args[0])
		},
	}
	validate := &cobra.Command{
		Use: "validate", Short: "Check the configuration file and environment overrides", Args: cobra.NoArgs,
		ValidArgsFunction: cobra.NoFileCompletions,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return manager.Validate(cmd)
		},
	}
	edit := newEdit(lifecycle)
	for _, action := range []*cobra.Command{set, unset, validate, edit} {
		commandio.AddShape(action, "config-action")
	}
	group.AddCommand(path, newList(lifecycle), newGet(lifecycle), set, unset, validate, edit)
	// Never let --output truncate the configuration during inspection or
	// recovery. The editor also needs the original terminal descriptors.
	for _, leaf := range group.Commands() {
		lifecycle.Register(leaf, commandio.Behavior{SkipIO: leaf == edit})
	}
	if err := help.RegisterGuides(group, guides); err != nil {
		panic(err)
	}
	return group
}

func complete(manager *settings.Manager, withValue bool) cobra.CompletionFunc {
	return func(_ *cobra.Command, args []string, prefix string) ([]string, cobra.ShellCompDirective) {
		var values []string
		switch {
		case len(args) == 0:
			values = manager.Keys()
		case len(args) == 1 && withValue:
			values = manager.Choices(args[0])
		}
		matches := make([]string, 0, len(values))
		for _, value := range values {
			if strings.HasPrefix(value, prefix) {
				matches = append(matches, value)
			}
		}
		return matches, cobra.ShellCompDirectiveNoFileComp
	}
}

func formats() []string { return []string{"text", formatPlain, formatJSON} }

func reportFormat(cmd *cobra.Command) (string, error) {
	format, err := cmd.Flags().GetString(commandio.FormatFlagName)
	if err != nil {
		return "", fmt.Errorf("read config format: %w", err)
	}
	switch format {
	case "text", formatPlain, formatJSON:
		return format, nil
	default:
		return "", errFormat
	}
}

func newGet(lifecycle *commandio.Lifecycle) *cobra.Command {
	var explain bool
	get := commandio.StructuredOutputCommand(&cobra.Command{
		Annotations: lifecycle.FlagCompletions.Annotations(),
		Use:         "get KEY", Short: "Print a resolved default", Args: cobra.ExactArgs(1),
		ValidArgsFunction: complete(lifecycle.Settings, false),
		RunE: func(cmd *cobra.Command, args []string) error {
			format, err := reportFormat(cmd)
			if err != nil {
				return err
			}
			entry, err := lifecycle.Settings.Get(cmd, args[0])
			if err != nil {
				return err
			}
			if format == formatJSON {
				return writeJSON(cmd, entry)
			}
			if !explain {
				return writeLine(cmd, entry.Value)
			}
			return writeReport(cmd, format, []settings.Entry{entry}, true)
		},
	}, formats)
	get.Flags().BoolVar(&explain, "explain", false, "show the setting's description, environment variable, resolved value and sources in priority order")
	return get
}

func newList(lifecycle *commandio.Lifecycle) *cobra.Command {
	var overrides bool
	list := commandio.StructuredOutputCommand(&cobra.Command{
		Annotations: lifecycle.FlagCompletions.Annotations(),
		Use:         "list", Short: "Show available defaults, sources and environment names", Args: cobra.NoArgs,
		ValidArgsFunction: cobra.NoFileCompletions,
		RunE: func(cmd *cobra.Command, _ []string) error {
			format, err := reportFormat(cmd)
			if err != nil {
				return err
			}
			entries, err := lifecycle.Settings.List(cmd, overrides)
			if err != nil {
				return err
			}
			if format == formatJSON {
				return writeJSON(cmd, entries)
			}
			return writeReport(cmd, format, entries, false)
		},
	}, formats)
	list.Flags().BoolVar(&overrides, "overrides", false, "show only keys set directly in the configuration file or environment")
	return list
}

func writeLine(cmd *cobra.Command, value string) error {
	printer := textdisplay.New(cmd.OutOrStdout(), textdisplay.Options{})
	printer.Line(value, textdisplay.Normal)
	return printer.Err()
}

func writeReport(cmd *cobra.Command, format string, entries []settings.Entry, explain bool) error {
	options := presentation.Output(cmd)
	if format == formatPlain {
		options.Rich = false
	}
	printer := textdisplay.New(cmd.OutOrStdout(), options)
	for i := range entries {
		entry := &entries[i]
		if i > 0 {
			printer.Blank()
		}
		printer.Heading(entry.Key + " = " + entry.Value)
		printer.Line(strings.ReplaceAll(entry.Description, "\n", " "), textdisplay.Normal)
		printer.Fields([]textdisplay.Field{
			{Label: "Environment", Value: entry.Env},
			{Label: "Source", Value: entry.Source},
		})
		if explain {
			printer.Section("Sources in priority order")
			layers := make([]textdisplay.Field, 0, len(entry.Layers))
			for _, layer := range entry.Layers {
				layers = append(layers, textdisplay.Field{Label: layer.Source, Value: layer.Value})
			}
			printer.Fields(layers)
		}
	}
	return printer.Err()
}

func writeJSON(cmd *cobra.Command, value any) error {
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal config report: %w", err)
	}
	data = append(textdisplay.EscapeJSONControls(data), '\n')
	n, err := cmd.OutOrStdout().Write(data)
	if err != nil {
		return fmt.Errorf("write config report: %w", err)
	}
	if n != len(data) {
		return io.ErrShortWrite
	}
	return nil
}
