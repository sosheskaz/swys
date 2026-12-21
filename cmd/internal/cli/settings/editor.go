package settings

import (
	"errors"
	"fmt"
	"io/fs"

	"github.com/spf13/cobra"

	"github.com/sosheskaz/swys/cmd/internal/cli/interrupt"
	"github.com/sosheskaz/swys/cmd/internal/cli/presentation"
	"github.com/sosheskaz/swys/internal/config"
)

// Edit runs editor on a draft of the selected file. Only the proposed file
// participates in validation, so unrelated environment settings cannot block repairs.
func (m *Manager) Edit(cmd *cobra.Command, editor func(string) error) error {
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
	// The root reports only the signal on interruption. Preserve the
	// recovery location even when that replaces the editor's diagnostic.
	if saved, ok := errors.AsType[config.RetainedDraftError](err); ok && interrupt.Of(cmd.Context()) != nil {
		return errors.Join(err, presentation.WriteError(cmd, saved))
	}
	return err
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
