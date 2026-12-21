package config

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestEditDraftKeepsOriginalReadableAndLocksWriters(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "config.toml")
	require.NoError(t, os.WriteFile(path, []byte("a = 1"), 0o600))
	var draft string
	assertLocked := func() {
		t.Helper()
		data, err := Read(path)
		require.NoError(t, err)
		assert.Equal(t, "a = 1", string(data))
		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 25*time.Millisecond)
			defer cancel()
			err := Update(ctx, path, false, func([]byte) ([]byte, error) {
				t.Error("writer acquired the lock during edit")
				return nil, nil
			})
			require.ErrorIs(t, err, context.DeadlineExceeded)
		})
	}
	err := EditDraft(t.Context(), path, true, func(name string) error {
		draft = name
		require.True(t, filepath.IsAbs(name))
		require.Equal(t, "config.toml", filepath.Base(name))
		require.NotEqual(t, path, name)
		data, err := Read(name)
		require.NoError(t, err)
		assert.Equal(t, "a = 1", string(data))
		if runtime.GOOS != "windows" {
			for file, mode := range map[string]fs.FileMode{filepath.Dir(name): 0o700, name: 0o600} {
				info, statErr := os.Stat(file)
				require.NoError(t, statErr)
				assert.Equal(t, mode, info.Mode().Perm())
			}
		}
		// Editors often save a sibling file and rename it into place.
		require.NoError(t, os.WriteFile(name+".new", []byte("a = 2"), 0o600))
		require.NoError(t, os.Rename(name+".new", name))
		assertLocked()
		return nil
	}, func(data []byte) error {
		assert.Equal(t, "a = 2", string(data))
		assertLocked()
		return nil
	})
	require.NoError(t, err)
	data, err := Read(path)
	require.NoError(t, err)
	assert.Equal(t, "a = 2", string(data))
	require.NotEmpty(t, draft)
	assert.NoDirExists(t, filepath.Dir(draft))
}

func TestUnlockedDraftWaitsForWriterBeforeSaving(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "config.toml")
	require.NoError(t, os.WriteFile(path, []byte("a = 1"), 0o600))
	err := Update(t.Context(), path, false, func(old []byte) ([]byte, error) {
		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 25*time.Millisecond)
			defer cancel()
			var draft string
			err := EditDraft(ctx, path, false, func(name string) error {
				draft = name
				t.Cleanup(func() { assert.NoError(t, os.RemoveAll(filepath.Dir(name))) })
				require.NoError(t, os.WriteFile(name, []byte("a = 2"), 0o600))
				return nil
			}, func([]byte) error { return nil })
			require.NotEmpty(t, draft, "the editor should run before acquiring the lock")
			require.ErrorIs(t, err, context.DeadlineExceeded)
			require.ErrorContains(t, err, draft)
			saved, readErr := Read(draft)
			require.NoError(t, readErr)
			require.Equal(t, "a = 2", string(saved))
		})
		return old, nil
	})
	require.NoError(t, err)
	saved, err := Read(path)
	require.NoError(t, err)
	require.Equal(t, "a = 1", string(saved))
}

func TestUnlockedDraftCreatesDirectoriesOnlyOnSave(t *testing.T) {
	t.Parallel()
	parent := filepath.Join(t.TempDir(), "missing")
	path := filepath.Join(parent, "nested", "config.toml")
	err := EditDraft(t.Context(), path, false, func(string) error { return nil }, func([]byte) error { return nil })
	require.NoError(t, err)
	require.NoDirExists(t, parent)
	err = EditDraft(t.Context(), path, false, func(name string) error {
		require.NoDirExists(t, parent)
		require.NoError(t, os.WriteFile(name, []byte("a = 1"), 0o600))
		return nil
	}, func([]byte) error { return nil })
	require.NoError(t, err)
	saved, err := Read(path)
	require.NoError(t, err)
	require.Equal(t, "a = 1", string(saved))
}

func TestEditDraftUnlockedPreservesConcurrentSave(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "config.toml")
	var draft string
	err := EditDraft(t.Context(), path, false, func(name string) error {
		draft = name
		t.Cleanup(func() { assert.NoError(t, os.RemoveAll(filepath.Dir(name))) })
		files, err := os.ReadDir(dir)
		require.NoError(t, err)
		assert.Empty(t, files, "unlocked editing must not create a lock or target")
		require.NoError(t, os.WriteFile(name, []byte("a = 1"), 0o600))
		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 25*time.Millisecond)
			defer cancel()
			require.NoError(t, Update(ctx, path, true, func([]byte) ([]byte, error) {
				return []byte("a = 2"), nil
			}))
		})
		return nil
	}, func([]byte) error { return nil })
	require.ErrorIs(t, err, ErrConflict)
	require.ErrorContains(t, err, draft)
	data, err := Read(draft)
	require.NoError(t, err)
	assert.Equal(t, "a = 1", string(data))
	data, err = Read(path)
	require.NoError(t, err)
	assert.Equal(t, "a = 2", string(data))
}

func TestEditDraftRecovery(t *testing.T) {
	t.Parallel()
	failed := fs.ErrPermission
	for _, scenario := range []string{"launch", "exit after save", "invalid", "invalid unchanged", "unchanged"} {
		t.Run(scenario, func(t *testing.T) {
			t.Parallel()
			path := filepath.Join(t.TempDir(), "config.toml")
			require.NoError(t, os.WriteFile(path, []byte("a = 1"), 0o600))
			before, err := os.Stat(path)
			require.NoError(t, err)
			var draft string
			changed := scenario == "exit after save" || scenario == "invalid"
			err = EditDraft(t.Context(), path, true, func(name string) error {
				draft = name
				t.Cleanup(func() { assert.NoError(t, os.RemoveAll(filepath.Dir(name))) })
				if changed {
					require.NoError(t, os.WriteFile(name, []byte("a ="), 0o600))
				}
				if scenario == "launch" || scenario == "exit after save" {
					return failed
				}
				return nil
			}, func([]byte) error {
				if scenario == "invalid" || scenario == "invalid unchanged" {
					return failed
				}
				return nil
			})
			if scenario == "unchanged" {
				require.NoError(t, err)
			} else {
				require.ErrorIs(t, err, failed)
			}
			require.NotEmpty(t, draft)
			if changed {
				require.ErrorContains(t, err, draft)
				data, readErr := Read(draft)
				require.NoError(t, readErr)
				assert.Equal(t, "a =", string(data))
			} else {
				assert.NoDirExists(t, filepath.Dir(draft))
			}
			after, err := os.Stat(path)
			require.NoError(t, err)
			assert.True(t, os.SameFile(before, after))
			got, err := Read(path)
			require.NoError(t, err)
			assert.Equal(t, "a = 1", string(got))
		})
	}
}

func TestEditDraftRejectsUnsafeSaves(t *testing.T) {
	t.Parallel()
	for scenario, want := range map[string]error{"directory": errSpecialFile, "missing": fs.ErrNotExist, "oversized": errConfigTooLarge} {
		t.Run(scenario, func(t *testing.T) {
			t.Parallel()
			path := filepath.Join(t.TempDir(), "config.toml")
			var draft string
			err := EditDraft(t.Context(), path, true, func(name string) error {
				draft = name
				t.Cleanup(func() { assert.NoError(t, os.RemoveAll(filepath.Dir(name))) })
				if scenario == "oversized" {
					require.NoError(t, os.Truncate(name, maxConfigBytes+1))
				} else {
					require.NoError(t, os.Remove(name))
					if scenario == "directory" {
						require.NoError(t, os.Mkdir(name, 0o700))
					}
				}
				return nil
			}, func([]byte) error { t.Error("unexpected validation"); return nil })
			require.ErrorIs(t, err, want)
			assert.NoFileExists(t, path)
			if scenario == "oversized" {
				require.ErrorContains(t, err, draft)
				require.FileExists(t, draft)
			} else {
				assert.NoDirExists(t, filepath.Dir(draft))
			}
		})
	}
}

func TestEditDraftRecoversInterruptedRename(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "config.toml")
	require.NoError(t, os.WriteFile(path, []byte("a = 1"), 0o600))
	var draft string
	err := EditDraft(t.Context(), path, true, func(name string) error {
		draft = name
		t.Cleanup(func() { assert.NoError(t, os.RemoveAll(filepath.Dir(name))) })
		require.NoError(t, os.WriteFile(name+".new", []byte("a = 2"), 0o600))
		require.NoError(t, os.Rename(name, name+".old"))
		return fs.ErrPermission
	}, func([]byte) error { t.Error("unexpected validation"); return nil })
	require.ErrorIs(t, err, fs.ErrPermission)
	data, readErr := Read(draft + ".new")
	require.NoError(t, readErr)
	require.Equal(t, "a = 2", string(data))
	require.ErrorContains(t, err, "retained at "+filepath.Dir(draft))
	data, readErr = Read(path)
	require.NoError(t, readErr)
	require.Equal(t, "a = 1", string(data))
}

func TestEditDraftRetry(t *testing.T) {
	t.Parallel()
	const invalid = "# keep this\nhttp.fake = '5s'\n"
	const fixed = "# keep this\nhttp.timeout = '5s'\n"
	for _, scenario := range []string{"repair", "concurrent save", "interrupted rename"} {
		t.Run(scenario, func(t *testing.T) {
			t.Parallel()
			path := filepath.Join(t.TempDir(), "config.toml")
			var draft string
			editor := Editor{
				Run: func(name string) error {
					if draft == "" {
						draft = name
						t.Cleanup(func() { assert.NoError(t, os.RemoveAll(filepath.Dir(name))) })
						require.NoError(t, os.WriteFile(name, []byte(invalid), 0o600))
						return nil
					}
					require.Equal(t, draft, name)
					data, err := Read(name)
					require.NoError(t, err)
					require.Equal(t, invalid, string(data))
					if scenario == "interrupted rename" {
						require.NoError(t, os.Rename(name, name+".old"))
						return fs.ErrPermission
					}
					require.NoError(t, os.WriteFile(name, []byte(fixed), 0o600))
					return nil
				},
				Retry: func(err error) error {
					require.ErrorContains(t, err, "http.fake")
					require.NoFileExists(t, path)
					if scenario == "concurrent save" {
						require.NoError(t, os.WriteFile(path, []byte("http.follow = true"), 0o600))
					}
					return nil
				},
			}
			err := Writer{}.EditDraft(t.Context(), path, scenario != "concurrent save", editor, func(data []byte) error {
				_, err := Decode(data)
				return err
			})
			switch scenario {
			case "repair":
				require.NoError(t, err)
				require.NoDirExists(t, filepath.Dir(draft))
				data, readErr := Read(path)
				require.NoError(t, readErr)
				require.Equal(t, fixed, string(data))
			case "concurrent save":
				require.ErrorIs(t, err, ErrConflict)
				require.ErrorContains(t, err, draft)
				data, readErr := Read(path)
				require.NoError(t, readErr)
				require.Equal(t, "http.follow = true", string(data))
			case "interrupted rename":
				require.ErrorIs(t, err, fs.ErrPermission)
				var retained RetainedDraftError
				require.ErrorAs(t, err, &retained)
				require.Equal(t, filepath.Dir(draft), retained.Path)
				require.False(t, retained.Resumable)
				require.FileExists(t, draft+".old")
				require.NoFileExists(t, path)
			}
		})
	}
}

func TestResumeUnchangedRequiresApproval(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path, backup := filepath.Join(dir, "config.toml"), filepath.Join(dir, "saved.toml")
	require.NoError(t, os.WriteFile(path, []byte("a = 1"), 0o600))
	require.NoError(t, os.WriteFile(backup, []byte("a = 2"), 0o600))
	editor := Editor{Resume: backup, Run: func(string) error { return nil }}
	edit := func() error {
		return Writer{}.EditDraft(t.Context(), path, true, editor, func([]byte) error { return nil })
	}
	require.ErrorIs(t, edit(), errUnconfirmed)
	data, err := Read(path)
	require.NoError(t, err)
	require.Equal(t, "a = 1", string(data))
	editor.ConfirmUnchanged = func() error { return nil }
	require.NoError(t, edit())
	data, err = Read(path)
	require.NoError(t, err)
	require.Equal(t, "a = 2", string(data))
	editor.Resume = path
	require.ErrorIs(t, edit(), fs.ErrInvalid)
}
