// Package flagcompletion controls registration in Cobra's process-wide flag registry.
package flagcompletion

import (
	"fmt"

	"github.com/spf13/cobra"
)

// Mode selects whether this command tree installs native flag completions.
type Mode bool

// Enabled registers callbacks for a shell completion consumer.
const Enabled Mode = true

const (
	annotation   = "swys.register-flag-completions"
	enabledValue = "true"
)

// IsRequest identifies a shell-generated completion invocation.
func IsRequest(args []string) bool {
	return len(args) != 0 && (args[0] == cobra.ShellCompRequestCmd || args[0] == cobra.ShellCompNoDescRequestCmd)
}

// Annotations marks a command before its flag builders run. Family commands
// can register their own flags before they are attached to the root.
func (mode Mode) Annotations() map[string]string {
	if mode {
		return map[string]string{annotation: enabledValue}
	}
	return nil
}

// Register installs a callback only on a tree that opted into Cobra's registry.
func Register(command *cobra.Command, name string, complete cobra.CompletionFunc) error {
	if command.Annotations[annotation] != enabledValue && command.Root().Annotations[annotation] != enabledValue {
		return nil
	}
	if err := command.RegisterFlagCompletionFunc(name, complete); err != nil {
		return fmt.Errorf("register completion for --%s: %w", name, err)
	}
	return nil
}
