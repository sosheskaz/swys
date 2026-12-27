package main

import (
	"os"
	"os/exec"
	"testing"
)

func TestSelection(t *testing.T) {
	for _, tt := range []struct {
		name, source             string
		windows, darwin, freebsd bool
	}{
		{"shared.go", "", false, false, false},
		{"file_windows_386_test.go", "", true, false, false},
		{"file_darwin_arm64.go", "", false, true, false},
		{"file_freebsd_test.go", "", false, false, true},
		{"store_change_bsd.go", "//go:build darwin || freebsd\n\n", false, true, true},
		{"stage.go", "//go:build !windows && !darwin\n\n", false, false, true},
		{"race.go", "//go:build freebsd && race\n\n", false, false, true},
		{"pure.go", "//go:build !cgo && darwin\n\n", false, true, false},
		{"unix.go", "//go:build unix\n\n", false, true, true},
		{"linux.go", "//go:build linux\n\n", false, false, false},
		{"runtime.go", "package p\nconst native = runtime.GOOS == \"windows\"\n", true, false, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got := selection{}
			if err := got.include(tt.name, []byte(tt.source)); err != nil {
				t.Fatal(err)
			}
			if got["windows"] != tt.windows || got["darwin"] != tt.darwin || got["freebsd"] != tt.freebsd {
				t.Errorf("got %v, want %+v", got, tt)
			}
		})
	}
}

func TestChanges(t *testing.T) {
	t.Chdir(t.TempDir())
	git := func(args ...string) {
		t.Helper()
		if out, err := exec.Command("git", args...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v: %s", args, err, out)
		}
	}
	write := func(name, src string) {
		t.Helper()
		if err := os.WriteFile(name, []byte(src+"package p\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	git("init", "-q")
	git("config", "commit.gpgsign", "false")
	git("config", "user.name", "test")
	git("config", "user.email", "test@example.invalid")
	write("old name_windows.go", "")
	write("tagged.go", "//go:build freebsd\n\n")
	git("add", ".")
	git("commit", "-qm", "base")
	git("mv", "old name_windows.go", "new_darwin.go")
	write("tagged.go", "")
	git("add", ".")
	git("commit", "-qm", "change")
	got := selection{}
	if err := got.changes("HEAD^1", "HEAD"); err != nil {
		t.Fatal(err)
	}
	if !got["windows"] || !got["darwin"] || !got["freebsd"] {
		t.Fatalf("expected old and new targets, got %v", got)
	}

	if err := os.MkdirAll(".github/workflows", 0o755); err != nil {
		t.Fatal(err)
	}
	write(".github/workflows/freebsd.yml", "")
	git("add", ".")
	git("commit", "-qm", "change only the FreeBSD workflow")
	got = selection{}
	if err := got.changes("HEAD^1", "HEAD"); err != nil {
		t.Fatal(err)
	}
	if !got["freebsd"] || got["windows"] || got["darwin"] {
		t.Fatalf("expected only FreeBSD, got %v", got)
	}
	if err := got.changes("missing-base", "HEAD"); err == nil {
		t.Fatal("missing base should fail selection")
	}
}
