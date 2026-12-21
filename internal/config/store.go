package config

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"time"
)

const (
	configFileName = "config.toml"
	maxConfigBytes = 4 << 20
)

var (
	// ErrConflict indicates that a concurrent edit prevented replacement.
	ErrConflict = errors.New("configuration changed during edit")
	// ErrCommitted indicates an error after the new contents became visible.
	ErrCommitted      = errors.New("configuration replaced but finalization failed")
	errConfigTooLarge = errors.New("configuration exceeds 4 MiB")
	errSpecialFile    = errors.New("configuration must be a regular file")
	errNoConfigHome   = errors.New("cannot determine absolute user configuration directory")
)

// DefaultPath follows XDG conventions on Unix, including macOS.
func DefaultPath() (string, error) {
	dir := os.Getenv("XDG_CONFIG_HOME")
	if runtime.GOOS == "windows" {
		appData, err := os.UserConfigDir()
		if err != nil {
			return "", fmt.Errorf("locate user configuration: %w", err)
		}
		dir = appData
	} else if !filepath.IsAbs(dir) {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", fmt.Errorf("locate user home: %w", err)
		}
		dir = filepath.Join(home, ".config")
	}
	if !filepath.IsAbs(dir) {
		return "", errNoConfigHome
	}
	return filepath.Join(dir, "swys", configFileName), nil
}

// Read reads up to 4 MiB from a regular file without waiting on a FIFO. A missing file wraps fs.ErrNotExist.
func Read(path string) ([]byte, error) {
	s, err := readFile(path)
	return s.data, err
}

type snapshot struct {
	info fs.FileInfo
	data []byte
}

func readFile(path string) (snapshot, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|readFlags, 0) //nolint:gosec // path is the selected user configuration
	if err != nil {
		return snapshot{}, err //nolint:wrapcheck // preserve the PathError without formatting a common missing-file result
	}
	info, err := f.Stat()
	if err != nil {
		return snapshot{}, errors.Join(err, f.Close())
	}
	if !info.Mode().IsRegular() {
		return snapshot{}, errors.Join(fmt.Errorf("%s: %w", path, errSpecialFile), f.Close())
	}
	if info.Size() < 0 || info.Size() > maxConfigBytes {
		return snapshot{}, errors.Join(errConfigTooLarge, f.Close())
	}
	// Read one byte past the reported size to detect growth without a
	// second buffer. Never parse a partial snapshot if the file changed.
	data := make([]byte, info.Size()+1)
	n, readErr := io.ReadFull(f, data)
	if errors.Is(readErr, io.ErrUnexpectedEOF) || errors.Is(readErr, io.EOF) {
		readErr = nil
	}
	if err = errors.Join(readErr, f.Close()); err != nil {
		return snapshot{}, fmt.Errorf("read configuration %s: %w", path, err)
	}
	if int64(n) != info.Size() {
		return snapshot{}, fmt.Errorf("%s: %w", path, ErrConflict)
	}
	return snapshot{info: info, data: data[:n]}, nil
}

// Update serializes cooperating writers, runs edit under the lock and replaces
// the resolved target only after a final check for external edits. A dangling
// symlink is never replaced or used to create a file at an unexpected path.
func Update(ctx context.Context, path string, create bool, edit func([]byte) ([]byte, error)) error {
	return update(ctx, path, create, true, edit)
}

func update(ctx context.Context, path string, create, useLock bool, edit func([]byte) ([]byte, error)) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("begin configuration edit: %w", err)
	}
	if reservedLock(filepath.Base(path)) {
		return fmt.Errorf("reserved lock path %s: %w", path, fs.ErrInvalid)
	}
	if create {
		dir, _ := filepath.Split(path)
		if dir != "" {
			if err := os.MkdirAll(dir, 0o700); err != nil {
				return fmt.Errorf("create configuration directory: %w", err)
			}
		}
	}
	target, err := resolveTarget(path, create)
	if err != nil {
		return err
	}
	if reservedLock(filepath.Base(target)) {
		return fmt.Errorf("reserved lock path %s: %w", target, fs.ErrInvalid)
	}
	var lock *os.File
	if useLock {
		lock, err = lockTarget(ctx, target)
		if err != nil {
			return fmt.Errorf("lock configuration %s: %w", target, err)
		}
	}
	committed, err := updateTarget(ctx, lock, path, target, create, edit)
	if lock != nil {
		err = errors.Join(err, lock.Close())
	}
	if err != nil && committed {
		return errors.Join(ErrCommitted, err)
	}
	return err
}

func resolveTarget(path string, create bool) (string, error) {
	// Check the link itself first. Another writer may install a missing
	// file before we acquire the lock, so resolve its parent in that case.
	if _, err := os.Lstat(path); !create || !errors.Is(err, fs.ErrNotExist) {
		if err != nil {
			return "", fmt.Errorf("inspect configuration: %w", err)
		}
		resolved, resolveErr := filepath.EvalSymlinks(path)
		if resolveErr != nil {
			return "", fmt.Errorf("resolve configuration: %w", resolveErr)
		}
		return resolved, nil
	}
	dir, name := filepath.Split(path)
	if dir == "" {
		dir = "."
	}
	resolved, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return "", fmt.Errorf("resolve configuration directory: %w", err)
	}
	return filepath.Join(resolved, name), nil
}

func lockTarget(ctx context.Context, target string) (*os.File, error) {
	lock, err := openLock(target)
	if err != nil {
		return nil, err
	}
	for {
		if err = ctx.Err(); err != nil {
			return nil, errors.Join(err, lock.Close())
		}
		ok, lockErr := tryLock(lock)
		if lockErr != nil {
			return nil, errors.Join(lockErr, lock.Close())
		}
		if ok {
			if err := checkLock(lock); err != nil {
				return nil, errors.Join(err, lock.Close())
			}
			return lock, nil
		}
		select {
		case <-ctx.Done():
			return nil, errors.Join(ctx.Err(), lock.Close())
		case <-time.After(10 * time.Millisecond):
		}
	}
}

func updateTarget(ctx context.Context, lock *os.File, path, target string, create bool, edit func([]byte) ([]byte, error)) (bool, error) {
	resolved, err := resolveTarget(path, create)
	if err != nil || resolved != target {
		return false, errors.Join(ErrConflict, err)
	}
	linkInfo, err := os.Lstat(path)
	if err != nil && (!create || !errors.Is(err, fs.ErrNotExist)) {
		return false, fmt.Errorf("inspect configuration path: %w", err)
	}
	old, err := readFile(target)
	if err != nil && (!create || !errors.Is(err, fs.ErrNotExist)) {
		return false, err
	}
	data, err := edit(bytes.Clone(old.data))
	if err != nil || bytes.Equal(data, old.data) {
		return false, err
	}
	if len(data) > maxConfigBytes {
		return false, errConfigTooLarge
	}
	tmp, err := newStage(filepath.Dir(target))
	if err != nil {
		return false, fmt.Errorf("create staging file: %w", err)
	}
	committed, updateErr := writeStage(ctx, lock, tmp, path, target, old, linkInfo, data)
	if !committed {
		return false, errors.Join(updateErr, os.Remove(tmp.Name()))
	}
	return true, updateErr
}

func writeStage(ctx context.Context, lock, tmp *os.File, path, target string, old snapshot, linkInfo fs.FileInfo, data []byte) (bool, error) {
	if err := finishStage(tmp, target, old.info, data); err != nil {
		return false, fmt.Errorf("finalize configuration permissions and data: %w", err)
	}
	if err := old.check(path, target, linkInfo); err != nil {
		return false, fmt.Errorf("%s: %w", path, err)
	}
	if lock != nil {
		if err := checkLock(lock); err != nil {
			return false, err
		}
	}
	if err := ctx.Err(); err != nil {
		return false, fmt.Errorf("before configuration commit: %w", err)
	}
	return replaceFile(tmp.Name(), target, old.info == nil)
}

// Editors need not honor the SwYS lock. Compare identity, permissions and
// contents as late as possible, including a re-resolution of the original path.
func (old snapshot) check(path, target string, linkInfo fs.FileInfo) error {
	if linkInfo != nil && linkInfo.Mode()&fs.ModeSymlink != 0 {
		now, err := os.Lstat(path)
		if err != nil || !unchanged(linkInfo, now) {
			return errors.Join(ErrConflict, err)
		}
	}
	resolved, err := resolveTarget(path, old.info == nil)
	if err != nil || resolved != target {
		return errors.Join(ErrConflict, err)
	}
	now, err := readFile(target)
	if old.info == nil && errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil || old.info == nil || !unchanged(old.info, now.info) || !bytes.Equal(old.data, now.data) {
		return errors.Join(ErrConflict, err)
	}
	return nil
}

func unchanged(before, after fs.FileInfo) bool {
	return os.SameFile(before, after) && before.Mode() == after.Mode() && before.ModTime().Equal(after.ModTime()) &&
		sameMetadata(before, after)
}

func writeAndClose(tmp *os.File, data []byte) error {
	_, err := tmp.Write(data)
	if err == nil {
		err = tmp.Sync()
	}
	return errors.Join(err, tmp.Close())
}

// A replacement while waiting or editing would let a second writer bypass
// the held lock. Reject that transaction without touching the target.
func checkLock(lock *os.File) error {
	opened, err := lock.Stat()
	if err != nil {
		return fmt.Errorf("inspect open configuration lock: %w", err)
	}
	current, err := os.Lstat(lock.Name())
	if err != nil || !privateLock(opened) || !current.Mode().IsRegular() || !os.SameFile(opened, current) {
		return fmt.Errorf("configuration lock %s: %w", lock.Name(), errors.Join(ErrConflict, err))
	}
	return nil
}
