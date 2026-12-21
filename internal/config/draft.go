package config

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/sosheskaz/swys/internal/securefile"
)

// EditDraft runs editor on a private copy and validates the saved bytes before
// replacing the configuration. Disabling the writer lock never disables the
// final check for conflicting changes. Failed edits retain a changed draft.
func EditDraft(ctx context.Context, path string, lock bool, editor func(string) error, validate func([]byte) error) error {
	var draft editDraft
	err := update(ctx, path, true, lock, func(old []byte) ([]byte, error) {
		if err := draft.create(old); err != nil {
			return nil, err
		}
		editorErr := editor(draft.name)
		// Even an editor that exits unsuccessfully may have saved changes.
		data, readErr := draft.read(old)
		if err := errors.Join(editorErr, readErr, ctx.Err()); err != nil {
			return nil, err
		}
		return data, validate(data)
	})
	return draft.finish(err)
}

type editDraft struct {
	name    string
	changed bool
}

// RetainedDraftError identifies the recoverable copy left by an unsuccessful edit.
type RetainedDraftError string

func (path RetainedDraftError) Error() string {
	return "edited configuration retained at " + string(path)
}

func (d *editDraft) create(data []byte) error {
	parent, err := filepath.Abs(os.TempDir())
	if err != nil {
		return fmt.Errorf("resolve temporary directory: %w", err)
	}
	dir, err := newDraftDir(parent)
	if err != nil {
		return fmt.Errorf("create private configuration draft directory: %w", err)
	}
	d.name = filepath.Join(dir, configFileName)
	file, err := securefile.OpenOrCreateOwnerOnly(d.name)
	if err != nil {
		return fmt.Errorf("create configuration draft: %w", err)
	}
	if err := writeAndClose(file, data); err != nil {
		return fmt.Errorf("write configuration draft: %w", err)
	}
	return nil
}

func (d *editDraft) read(old []byte) ([]byte, error) {
	// Editors can replace the file. Check the saved entry itself before
	// opening it, then verify that the descriptor was for that same file.
	info, err := os.Lstat(d.name)
	if err != nil {
		return nil, fmt.Errorf("inspect configuration draft: %w", err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("read configuration draft: %w", errSpecialFile)
	}
	// Retain an unreadable or oversized regular file for manual recovery.
	d.changed = true
	saved, err := readFile(d.name)
	if err != nil {
		return nil, fmt.Errorf("read configuration draft: %w", err)
	}
	if !unchanged(info, saved.info) {
		return nil, fmt.Errorf("read configuration draft: %w", ErrConflict)
	}
	d.changed = !bytes.Equal(saved.data, old)
	return saved.data, nil
}

func (d *editDraft) finish(err error) error {
	if d.name == "" {
		return err
	}
	dir := filepath.Dir(d.name)
	if err != nil && !errors.Is(err, ErrCommitted) {
		if d.changed {
			return errors.Join(err, RetainedDraftError(d.name))
		}
		// A failed rename-save can leave the only copy of an edit in a
		// sibling file. Remove the unchanged seed and only an empty directory.
		if removeErr := os.Remove(d.name); removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
			return errors.Join(err, removeErr, RetainedDraftError(dir))
		}
		if removeErr := os.Remove(dir); removeErr != nil {
			return errors.Join(err, removeErr, RetainedDraftError(dir))
		}
		return err
	}
	if cleanupErr := os.RemoveAll(dir); cleanupErr != nil {
		if err == nil && d.changed {
			err = ErrCommitted
		}
		return errors.Join(err, fmt.Errorf("remove draft directory: %w", cleanupErr))
	}
	return err
}
