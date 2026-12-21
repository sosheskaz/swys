package config

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// EditDraft edits a private copy without a lock wait notification.
func EditDraft(ctx context.Context, path string, lock bool, editor func(string) error, validate func([]byte) error) error {
	return Writer{}.EditDraft(ctx, path, lock, editor, validate)
}

// EditDraft validates a private copy and retains changed drafts on failure.
// Without a session lock, a changed draft still takes the lock when saving.
func (w Writer) EditDraft(ctx context.Context, path string, lock bool, editor func(string) error, validate func([]byte) error) error {
	var draft editDraft
	err := w.update(ctx, path, true, lock, func(old []byte) ([]byte, error) {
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
	root    *os.Root
	dirInfo os.FileInfo
	name    string
	created bool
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
	root, err := os.OpenRoot(dir)
	if err != nil {
		return fmt.Errorf("open private configuration draft directory: %w", err)
	}
	d.root = root
	d.name = filepath.Join(dir, configFileName)
	d.dirInfo, err = root.Stat(".")
	if err != nil {
		return fmt.Errorf("inspect private configuration draft directory: %w", err)
	}
	if err := checkDraftDir(root, d.dirInfo); err != nil {
		return fmt.Errorf("verify private configuration draft directory: %w", err)
	}
	file, err := newDraftSeed(root)
	if err != nil {
		return fmt.Errorf("create configuration draft: %w", err)
	}
	d.created = true
	if err := writeAndClose(file, data); err != nil {
		return fmt.Errorf("write configuration draft: %w", err)
	}
	return d.checkDirectory()
}

func (d *editDraft) checkDirectory() error {
	info, err := os.Lstat(filepath.Dir(d.name))
	if err != nil || !os.SameFile(d.dirInfo, info) {
		return fmt.Errorf("configuration draft directory: %w", errors.Join(ErrConflict, err))
	}
	return nil
}

func (d *editDraft) read(old []byte) ([]byte, error) {
	if err := d.checkDirectory(); err != nil {
		return nil, err
	}
	// Editors can replace the file. Check the saved entry itself before
	// opening it, then verify that the descriptor was for that same file.
	info, err := d.root.Lstat(configFileName)
	if err != nil {
		return nil, fmt.Errorf("inspect configuration draft: %w", err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("read configuration draft: %w", errSpecialFile)
	}
	// Retain an unreadable or oversized regular file for manual recovery.
	d.changed = true
	file, err := d.root.OpenFile(configFileName, os.O_RDONLY|readFlags, 0)
	if err != nil {
		return nil, fmt.Errorf("open configuration draft: %w", err)
	}
	saved, err := readSnapshot(file)
	if err != nil {
		return nil, fmt.Errorf("read configuration draft: %w", err)
	}
	if !unchanged(info, saved.info) {
		return nil, fmt.Errorf("read configuration draft: %w", ErrConflict)
	}
	if err := d.checkDirectory(); err != nil {
		return nil, err
	}
	d.changed = !bytes.Equal(saved.data, old)
	return saved.data, nil
}

func (d *editDraft) finish(err error) error {
	if d.root == nil {
		return err
	}
	if d.dirInfo == nil {
		return errors.Join(err, d.root.Close())
	}
	// Do not change or report a recovery path into a replacement directory.
	if dirErr := d.checkDirectory(); dirErr != nil {
		return errors.Join(err, dirErr, d.root.Close())
	}
	dir := filepath.Dir(d.name)
	if err != nil && !errors.Is(err, ErrCommitted) {
		return d.retainFailedEdit(dir, err)
	}
	if cleanupErr := d.removeDirectory(dir); cleanupErr != nil {
		if err == nil && d.changed {
			err = ErrCommitted
		}
		return errors.Join(err, fmt.Errorf("remove draft directory: %w", cleanupErr))
	}
	return err
}

func (d *editDraft) retainFailedEdit(dir string, cause error) error {
	if d.changed {
		return errors.Join(cause, d.root.Close(), RetainedDraftError(d.name))
	}
	// A failed rename-save can leave the only copy of an edit in a
	// sibling file. Remove the unchanged seed and only an empty directory.
	var removeErr error
	if d.created {
		removeErr = d.root.Remove(configFileName)
	}
	if errors.Is(removeErr, os.ErrNotExist) {
		removeErr = nil
	}
	if cleanupErr := errors.Join(removeErr, d.root.Close()); cleanupErr != nil {
		return errors.Join(cause, cleanupErr, RetainedDraftError(dir))
	}
	if dirErr := os.Remove(dir); dirErr != nil {
		return errors.Join(cause, dirErr, RetainedDraftError(dir))
	}
	return cause
}

func (d *editDraft) removeDirectory(dir string) error {
	directory, err := d.root.Open(".")
	if err != nil {
		return errors.Join(err, d.root.Close())
	}
	names, err := directory.Readdirnames(-1)
	err = errors.Join(err, directory.Close())
	for _, name := range names {
		err = errors.Join(err, d.root.RemoveAll(name))
	}
	if err := errors.Join(err, d.root.Close()); err != nil {
		return err
	}
	return os.Remove(dir) //nolint:wrapcheck // the caller identifies cleanup failures.
}
