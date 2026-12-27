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
	s, err := readFile(path, false)
	return s.data, err
}

type snapshot struct {
	access accessSnapshot
	info   fs.FileInfo
	data   []byte
}

func readFile(path string, forEdit bool) (snapshot, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|readFlags, 0) //nolint:gosec // path is the selected user configuration
	if err != nil {
		return snapshot{}, err //nolint:wrapcheck // preserve the PathError without formatting a common missing-file result
	}
	return readSnapshot(f, forEdit)
}

// readSnapshot consumes the descriptor, including on error.
func readSnapshot(f *os.File, forEdit bool) (snapshot, error) {
	info, err := f.Stat()
	if err != nil {
		return snapshot{}, errors.Join(err, f.Close())
	}
	if !info.Mode().IsRegular() {
		return snapshot{}, errors.Join(fmt.Errorf("%s: %w", f.Name(), errSpecialFile), f.Close())
	}
	if info.Size() < 0 || info.Size() > maxConfigBytes {
		return snapshot{}, errors.Join(errConfigTooLarge, f.Close())
	}
	var access accessSnapshot
	if forEdit {
		access, err = inspectAccess(f)
		if err != nil {
			return snapshot{}, errors.Join(err, f.Close())
		}
	}
	// Read one byte past the reported size to detect growth without a
	// second buffer. Never parse a partial snapshot if the file changed.
	data := make([]byte, info.Size()+1)
	n, readErr := io.ReadFull(f, data)
	if errors.Is(readErr, io.ErrUnexpectedEOF) || errors.Is(readErr, io.EOF) {
		readErr = nil
	}
	if err = errors.Join(readErr, f.Close()); err != nil {
		return snapshot{}, fmt.Errorf("read configuration %s: %w", f.Name(), err)
	}
	if int64(n) != info.Size() {
		return snapshot{}, fmt.Errorf("%s: %w", f.Name(), ErrConflict)
	}
	return snapshot{info: info, data: data[:n], access: access}, nil
}

// Writer optionally reports lock contention once per transaction.
type Writer struct {
	OnWait func() error
}

// Update runs an edit without a lock wait notification.
func Update(ctx context.Context, path string, create bool, edit func([]byte) ([]byte, error)) error {
	return Writer{}.Update(ctx, path, create, edit)
}

// Update serializes cooperating writers, runs edit under the lock and replaces
// the resolved target only after a final check for external edits. A dangling
// symlink is never replaced or used to create a file at an unexpected path.
func (w Writer) Update(ctx context.Context, path string, create bool, edit func([]byte) ([]byte, error)) error {
	return w.update(ctx, path, create, true, func(old snapshot) ([]byte, error) {
		return edit(bytes.Clone(old.data))
	})
}

func (w Writer) update(ctx context.Context, path string, create, lockEarly bool, edit func(snapshot) ([]byte, error)) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("begin configuration edit: %w", err)
	}
	if reservedLock(filepath.Base(path)) {
		return fmt.Errorf("reserved lock path %s: %w", path, fs.ErrInvalid)
	}
	target, err := resolveTarget(path, create)
	if err != nil {
		return err
	}
	if reservedLock(filepath.Base(target)) {
		return fmt.Errorf("reserved lock path %s: %w", target, fs.ErrInvalid)
	}
	tx := transaction{writer: w, path: path, target: target, create: create}
	if lockEarly {
		if err := tx.acquire(ctx); err != nil {
			return err
		}
	}
	committed, err := tx.run(ctx, edit)
	if tx.lock != nil {
		err = errors.Join(err, tx.lock.Close())
	}
	if committed && err != nil {
		return errors.Join(ErrCommitted, err)
	}
	return err
}

type transaction struct {
	writer       Writer
	lock         *os.File
	path, target string
	create       bool
}

func (tx *transaction) acquire(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("before locking configuration: %w", err)
	}
	if tx.create {
		if err := os.MkdirAll(filepath.Dir(tx.target), 0o700); err != nil {
			return fmt.Errorf("create configuration directory: %w", err)
		}
	}
	lock, err := tx.writer.lockTarget(ctx, tx.target)
	if err != nil {
		return fmt.Errorf("lock configuration %s: %w", tx.target, err)
	}
	tx.lock = lock
	return nil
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
	// Keep missing directories virtual until a lock is needed. Resolve the
	// existing prefix now so a new symlink cannot redirect an unlocked save.
	dir, name := filepath.Split(path)
	return resolveMissing(dir, name)
}

func resolveMissing(dir, name string) (string, error) {
	if name == "" || name == "." || name == ".." {
		return "", fmt.Errorf("missing configuration filename: %w", fs.ErrInvalid)
	}
	// Peel off only missing components. Cleaning the full path would
	// collapse link/.. before the OS has resolved the symlink.
	for dir != "" {
		end := len(dir)
		for end > 0 && os.IsPathSeparator(dir[end-1]) {
			end--
		}
		if end <= len(filepath.VolumeName(dir)) {
			break
		}
		if _, err := os.Lstat(dir[:end]); !errors.Is(err, fs.ErrNotExist) {
			break
		}
		parent, base := filepath.Split(dir[:end])
		if base == ".." {
			return "", fmt.Errorf("unresolved parent directory %s: %w", dir, fs.ErrNotExist)
		}
		dir, name = parent, filepath.Join(base, name)
	}
	if dir == "" {
		dir = "."
	}
	resolved, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return "", fmt.Errorf("resolve configuration directory: %w", err)
	}
	return filepath.Join(resolved, name), nil
}

func (w Writer) lockTarget(ctx context.Context, target string) (*os.File, error) {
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
		if w.OnWait != nil {
			if err := w.OnWait(); err != nil {
				return nil, errors.Join(err, lock.Close())
			}
			w.OnWait = nil
		}
		select {
		case <-ctx.Done():
			return nil, errors.Join(ctx.Err(), lock.Close())
		case <-time.After(10 * time.Millisecond):
		}
	}
}

func (tx *transaction) run(ctx context.Context, edit func(snapshot) ([]byte, error)) (bool, error) {
	resolved, err := resolveTarget(tx.path, tx.create)
	if err != nil || resolved != tx.target {
		return false, errors.Join(ErrConflict, err)
	}
	linkInfo, err := os.Lstat(tx.path)
	if err != nil && (!tx.create || !errors.Is(err, fs.ErrNotExist)) {
		return false, fmt.Errorf("inspect configuration path: %w", err)
	}
	old, err := readFile(tx.target, true)
	if err != nil && (!tx.create || !errors.Is(err, fs.ErrNotExist)) {
		return false, err
	}
	data, err := edit(old)
	if err != nil || bytes.Equal(data, old.data) {
		return false, err
	}
	if len(data) > maxConfigBytes {
		return false, errConfigTooLarge
	}
	if err := tx.lockForSave(ctx, old, linkInfo); err != nil {
		return false, err
	}
	tmp, err := newStage(filepath.Dir(tx.target))
	if err != nil {
		return false, fmt.Errorf("create staging file: %w", err)
	}
	committed, updateErr := tx.writeStage(ctx, tmp, old, linkInfo, data)
	if !committed {
		return false, errors.Join(updateErr, os.Remove(tmp.Name()))
	}
	return true, updateErr
}

// An unlocked editor still serializes the final check and replacement.
// Reject a redirected path before creating a lock, then check the original
// snapshot under that lock in case another writer finished while we waited.
func (tx *transaction) lockForSave(ctx context.Context, old snapshot, linkInfo fs.FileInfo) error {
	if tx.lock != nil {
		return nil
	}
	resolved, err := resolveTarget(tx.path, tx.create)
	if err != nil || resolved != tx.target {
		return errors.Join(ErrConflict, err)
	}
	if err := tx.acquire(ctx); err != nil {
		return err
	}
	return old.check(tx.path, tx.target, linkInfo)
}

func (tx *transaction) writeStage(ctx context.Context, tmp *os.File, old snapshot, linkInfo fs.FileInfo, data []byte) (bool, error) {
	if err := finishStage(tmp, tx.target, old, data); err != nil {
		return false, fmt.Errorf("finalize configuration permissions and data: %w", err)
	}
	if err := old.check(tx.path, tx.target, linkInfo); err != nil {
		return false, fmt.Errorf("%s: %w", tx.path, err)
	}
	if err := checkLock(tx.lock); err != nil {
		return false, err
	}
	if err := ctx.Err(); err != nil {
		return false, fmt.Errorf("before configuration commit: %w", err)
	}
	return replaceFile(tmp.Name(), tx.target, old.info == nil)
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
	now, err := readFile(target, true)
	if old.info == nil && errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil || old.info == nil || !old.matches(now.info, now.access) || !bytes.Equal(old.data, now.data) {
		return errors.Join(ErrConflict, err)
	}
	return nil
}

func unchanged(before, after fs.FileInfo) bool {
	return sameFileState(before, after) && sameMetadata(before, after)
}

func sameFileState(before, after fs.FileInfo) bool {
	return os.SameFile(before, after) && before.Mode() == after.Mode() && before.ModTime().Equal(after.ModTime())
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
