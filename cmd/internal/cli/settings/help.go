package settings

import (
	"fmt"
	"strconv"

	"github.com/spf13/cobra"
)

// ReferenceHelp describes the selected command's bindings without loading
// configuration. Restore the original flags for completions and config comments.
func (m *Manager) ReferenceHelp(cmd *cobra.Command, render func()) {
	group := m.commands[cmd]
	var restore []func()
	defer func() {
		for _, undo := range restore {
			undo()
		}
	}()
	add := func(b binding) {
		if b.flag != nil && !b.flag.Hidden {
			restore = append(restore, b.annotateHelp())
		}
	}
	if group != nil {
		if err := group.visit(cmd, cmd.LocalFlags(), func(b binding) error { add(b); return nil }); err != nil {
			panic(err)
		}
	}
	// Only operational commands apply global.style. Show it at the root
	// as well, where the persistent flag is defined.
	if cmd == cmd.Root() || (group != nil && group.bound) {
		add(globalStyle(cmd))
	}
	render()
	if len(restore) != 0 {
		const hint = "\nInspect a default with 'swys config get KEY --explain' or change it with 'swys config set KEY VALUE'."
		if _, err := fmt.Fprintln(cmd.OutOrStdout(), hint); err != nil {
			cmd.PrintErrf("write configuration help: %v\n", err)
		}
	}
}

func (b binding) annotateHelp() func() {
	f := b.flag
	usage, def := f.Usage, f.DefValue
	// pflag appends nonzero defaults after the entire usage. Keep them on
	// the description line, ahead of the configuration details.
	zero := ""
	switch b.kind() {
	case intKind:
		zero = "0"
	case boolKind:
		zero = "false"
	case durationKind:
		zero = "0s"
	}
	if def != zero {
		value := def
		if b.kind() == stringKind {
			value = strconv.Quote(value)
		}
		f.Usage += " (default " + value + ")"
		f.DefValue = zero
	}
	key, env := b.key, envName(b.key)
	if shared := b.fallback(); shared != "" {
		key += " (inherits " + shared + ")"
		env += " (inherits " + envName(shared) + ")"
	}
	f.Usage += "\nConfig: " + key + "\nEnv:    " + env
	return func() { f.Usage, f.DefValue = usage, def }
}
