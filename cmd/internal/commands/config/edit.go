package config

import (
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/sosheskaz/swys/cmd/internal/cli/commandio"
	"github.com/sosheskaz/swys/cmd/internal/cli/interrupt"
	"github.com/sosheskaz/swys/cmd/internal/cli/settings"
)

func newEdit(lifecycle *commandio.Lifecycle) *cobra.Command {
	edit := &cobra.Command{
		Use: "edit", Short: "Edit a private draft in VISUAL or EDITOR and validate it before saving",
		Args: cobra.NoArgs, ValidArgsFunction: cobra.NoFileCompletions,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := lifecycle.ValidateIO(cmd); err != nil {
				return err
			}
			args, err := editorArgs()
			if err != nil {
				return err
			}
			return lifecycle.Settings.Edit(cmd, func(path string) error {
				// Pass the absolute draft path as one literal argument, with
				// no shell expansion of it or the editor configuration.
				process := exec.CommandContext(cmd.Context(), args[0], append(args[1:], path)...) //nolint:gosec // VISUAL or EDITOR explicitly selects the executable.
				process.Stdin = cmd.InOrStdin()
				process.Stdout = cmd.OutOrStdout()
				process.Stderr = cmd.ErrOrStderr()
				if runtime.GOOS != "windows" {
					// Unix terminal editors receive the same group SIGINT as
					// SwYS. Let them handle it and restore the terminal on exit.
					release := interrupt.ForegroundChild(cmd.Context())
					defer release()
					process.Cancel = func() error { return process.Process.Signal(syscall.SIGTERM) }
				}
				process.WaitDelay = 2 * time.Second
				if err := process.Run(); err != nil {
					return fmt.Errorf("run editor %q: %w", args[0], err)
				}
				return nil
			})
		},
	}
	edit.Flags().Bool("lock", true, "hold the configuration writer lock while the editor is open")
	lifecycle.Settings.Register(edit, settings.Rule{Name: "lock"})
	return edit
}

func editorArgs() ([]string, error) {
	for _, name := range []string{"VISUAL", "EDITOR"} {
		if value := strings.TrimSpace(os.Getenv(name)); value != "" {
			args, err := parseEditor(value)
			if err != nil {
				return nil, fmt.Errorf("invalid %s: %w", name, err)
			}
			return args, nil
		}
	}
	if runtime.GOOS == "windows" {
		return []string{"notepad.exe"}, nil
	}
	return []string{"vi"}, nil
}
