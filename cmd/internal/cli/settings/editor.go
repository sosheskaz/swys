package settings

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"github.com/sosheskaz/swys/cmd/internal/cli/interrupt"
	"github.com/sosheskaz/swys/cmd/internal/cli/presentation"
	"github.com/sosheskaz/swys/internal/config"
)

// Edit runs editor on a draft of the selected file. Only the proposed file
// participates in validation, so unrelated environment settings cannot block repairs.
func (m *Manager) Edit(cmd *cobra.Command, editor config.Editor) error {
	path, err := m.editPath(cmd)
	if err != nil {
		return err
	}
	lock, err := m.editLock(cmd)
	if err != nil {
		return err
	}
	err = configWriter(cmd).EditDraft(cmd.Context(), path, lock, editor, func(data []byte) error {
		file, err := config.Decode(data)
		if err != nil {
			return err
		}
		return m.validate(sources{file: file})
	})
	saved, ok := errors.AsType[config.RetainedDraftError](err)
	if !ok {
		return err
	}
	var hint error
	if saved.Resumable {
		command := "swys config edit --resume " + shellPath(saved.Path) + " --config " + shellPath(recoveryTarget(path))
		if cmd.Flags().Changed("lock") {
			command += " --lock=" + strconv.FormatBool(lock)
		}
		hint = resumeHintError(command)
	}
	// The root reports only the signal on interruption. Preserve the
	// recovery instructions even when that replaces the editor's diagnostic.
	if interrupt.Of(cmd.Context()) != nil {
		return errors.Join(err, presentation.WriteError(cmd, errors.Join(saved, hint)))
	}
	return errors.Join(err, hint)
}

type resumeHintError string

func (h resumeHintError) Error() string { return "Resume with " + string(h) }

// Anchor the target even if the user later changes directories or unsets
// SWYS_CONFIG. On Unix, cleaning link/.. can point to a different file.
func recoveryTarget(path string) string {
	if filepath.IsAbs(path) {
		return path
	}
	if runtime.GOOS == "windows" {
		if absolute, err := filepath.Abs(path); err == nil {
			return absolute
		}
	} else if dir, err := os.Getwd(); err == nil {
		return dir + "/" + path
	}
	return path
}

// Quote paths for a POSIX shell or PowerShell, including literal apostrophes.
func shellPath(path string) string {
	if strings.Trim(path, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_./-") == "" {
		return path
	}
	quote := `'\''`
	if runtime.GOOS == "windows" {
		quote = "''"
	}
	return "'" + strings.ReplaceAll(path, "'", quote) + "'"
}

func (m *Manager) editLock(cmd *cobra.Command) (bool, error) {
	if !cmd.Flags().Changed("lock") {
		// This preliminary read only selects the locking policy. The editor's
		// actual snapshot must be taken after acquiring the requested lock.
		// A missing or broken file must remain editable with the safe default.
		s, err := m.load(cmd)
		if err != nil && !errors.Is(err, fs.ErrNotExist) && !errors.Is(err, config.ErrInvalidConfig) {
			return false, err
		}
		b, err := m.find("config.edit.lock")
		if err != nil {
			return false, err
		}
		if err := s.applyBinding(cmd, b); err != nil {
			return false, err
		}
	}
	lock, err := cmd.Flags().GetBool("lock")
	if err != nil {
		return false, fmt.Errorf("read --lock: %w", err)
	}
	return lock, nil
}
