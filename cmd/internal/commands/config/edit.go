package config

import (
	"bufio"
	"context"
	"errors"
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
	"github.com/sosheskaz/swys/cmd/internal/cli/presentation"
	"github.com/sosheskaz/swys/cmd/internal/cli/settings"
	"github.com/sosheskaz/swys/internal/config"
	"github.com/sosheskaz/swys/internal/contextio"
)

var (
	errEmptyResume = errors.New("--resume requires a draft path")
	errNotSaved    = errors.New("configuration not saved")
)

func newEdit(lifecycle *commandio.Lifecycle) *cobra.Command {
	var resume string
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
			if cmd.Flags().Changed("resume") && resume == "" {
				return errEmptyResume
			}
			editor := config.Editor{
				Resume: resume,
				Run:    func(path string) error { return runEditor(cmd, args, path) },
			}
			if terminal, _ := presentation.Terminal(cmd.ErrOrStderr()); terminal && commandio.InputIsTerminal(cmd.InOrStdin()) {
				editor.Retry = func(invalid error) error {
					if err := presentation.WriteError(cmd, invalid); err != nil {
						return errors.Join(invalid, err)
					}
					return confirmEdit(cmd, "Reopen this draft? [Y/n] ", true)
				}
				editor.ConfirmUnchanged = func() error {
					return confirmEdit(cmd, "Replace the current configuration with this unchanged draft? [y/N] ", false)
				}
			}
			return lifecycle.Settings.Edit(cmd, editor)
		},
	}
	edit.Flags().Bool("lock", true, "hold the configuration writer lock while the editor is open")
	edit.Flags().StringVar(&resume, "resume", "", "review a private copy of a saved draft, keeping the original backup")
	if err := edit.MarkFlagFilename("resume"); err != nil {
		panic(err)
	}
	lifecycle.Settings.Explicit(edit, "resume")
	lifecycle.Settings.Register(edit, settings.Rule{Name: "lock"})
	return edit
}

func runEditor(cmd *cobra.Command, args []string, path string) error {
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
}

func confirmEdit(cmd *cobra.Command, question string, defaultYes bool) error {
	ctx, cancel := context.WithCancel(cmd.Context())
	defer cancel()
	scanner := bufio.NewScanner(contextio.NewReader(ctx, cmd.InOrStdin()))
	for {
		if _, err := fmt.Fprint(cmd.ErrOrStderr(), question); err != nil {
			return fmt.Errorf("write configuration prompt: %w", err)
		}
		if !scanner.Scan() {
			if err := scanner.Err(); err != nil {
				return fmt.Errorf("read configuration prompt: %w", err)
			}
			return errNotSaved
		}
		switch strings.ToLower(strings.TrimSpace(scanner.Text())) {
		case "y", "yes":
			return nil
		case "":
			if defaultYes {
				return nil
			}
			return errNotSaved
		case "n", "no":
			return errNotSaved
		}
	}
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
