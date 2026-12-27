// Command native selects native PR tests from both sides of the merge diff.
package main

import (
	"bytes"
	"fmt"
	"go/build"
	"io"
	"log"
	"os/exec"
	"path/filepath"
	"strings"
)

var systems = []string{"linux", "windows", "darwin", "freebsd"}

type selection map[string]bool

func main() {
	selected := selection{}
	if err := selected.changes("HEAD^1", "HEAD"); err != nil {
		log.Fatal(err)
	}
	for _, system := range systems[1:] {
		fmt.Printf("%s=%t\n", system, selected[system])
	}
}

// Disabling rename detection turns moves into deletion/addition pairs. Inspect
// both revisions of modified files too, since a build tag can disappear.
func (s selection) changes(base, head string) error {
	for _, side := range []struct{ rev, filter string }{{base, "DMT"}, {head, "AMT"}} {
		files, err := exec.Command("git", "diff", "--name-only", "-z", "--no-renames",
			"--diff-filter="+side.filter, base, head, "--", "*.go", ":(exclude).github/scripts/native/**",
			".github/scripts/test-freebsd-fifo-acl.sh", ".github/workflows/freebsd.yml",
			".github/workflows/native-go.yml").Output()
		if err != nil {
			return fmt.Errorf("list changed files: %w", err)
		}
		for name := range strings.SplitSeq(string(files), "\x00") {
			switch name {
			case "":
				continue
			case ".github/workflows/native-go.yml":
				s["darwin"], s["windows"] = true, true
				continue
			case ".github/scripts/test-freebsd-fifo-acl.sh", ".github/workflows/freebsd.yml":
				s["freebsd"] = true
				continue
			}
			src, err := exec.Command("git", "cat-file", "blob", side.rev+":"+name).Output()
			if err != nil {
				return fmt.Errorf("read %q at %s: %w", name, side.rev, err)
			}
			if err := s.include(name, src); err != nil {
				return fmt.Errorf("check %q at %s: %w", name, side.rev, err)
			}
		}
	}
	return nil
}

func (s selection) include(name string, src []byte) error {
	ctx := build.Default
	ctx.OpenFile = func(string) (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(src)), nil
	}
	// Compare systems at the same architecture. Shared Go files need only
	// ordinary CI unless they contain an explicit runtime platform branch.
	for _, arch := range []string{"amd64", "arm64", "386"} {
		ctx.GOARCH = arch
		for _, race := range []bool{false, true} {
			ctx.CgoEnabled = race
			ctx.BuildTags = nil
			if race {
				ctx.BuildTags = []string{"race"}
			}
			if err := s.match(ctx, name, src); err != nil {
				return err
			}
		}
	}
	return nil
}

func (s selection) match(ctx build.Context, name string, src []byte) error {
	matches := selection{}
	for _, system := range systems {
		ctx.GOOS = system
		match, err := ctx.MatchFile("", filepath.Base(name))
		if err != nil {
			return err
		}
		if match {
			matches[system] = true
		}
	}
	for system := range matches {
		if len(matches) != len(systems) || (bytes.Contains(src, []byte("runtime.GOOS")) &&
			bytes.Contains(src, []byte(`"`+system+`"`))) {
			s[system] = true
		}
	}
	return nil
}
