//go:build unix

package help_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"syscall"
	"testing"
	"testing/fstest"
	"time"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"

	"github.com/sosheskaz/swys/cmd/internal/cli/help"
)

func TestGuidePagerWrapperCancellation(t *testing.T) {
	t.Parallel()
	const script = `#!/bin/sh
if [ "$2" = viewer ]; then
    trap 'echo done > "$1/viewer-done"' 0
    trap 'exit 0' TERM
    echo started > "$1/started"
    while [ -d "$1" ] && [ ! -f "$1/release" ]; do sleep 0.05; done
    exit 0
fi
exec 3<&0
/bin/sh "$0" "$1" viewer <&3 &
viewer=$!
if [ "$2" = cooperative ]; then
    trap 'kill "$viewer"; wait "$viewer"; echo reaped > "$1/reaped"; exit 0' TERM
else
    trap '' TERM
fi
echo ready > "$1/ready"
wait "$viewer"
`
	for _, mode := range []string{"cooperative", "unresponsive"} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			wrapper := filepath.Join(dir, "wrapper.sh")
			require.NoError(t, os.WriteFile(wrapper, []byte(script), 0o600))
			pager := "/bin/sh " + quotePagerTestArgument(wrapper) + " " + quotePagerTestArgument(dir) + " " + mode
			deadline, stop := context.WithTimeout(t.Context(), 15*time.Second)
			defer stop()
			ctx, cancel := context.WithCancel(deadline)
			defer cancel()
			command := &cobra.Command{}
			command.SetContext(ctx)
			command.SetOut(io.Discard)
			command.SetErr(io.Discard)
			guide := []byte("guide\n")
			if mode == "cooperative" {
				null, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
				require.NoError(t, err)
				t.Cleanup(func() { require.NoError(t, null.Close()) })
				command.SetOut(null)
				command.SetErr(null)
			} else {
				// The viewer keeps the guide and output pipes open without reading.
				guide = bytes.Repeat(guide, 1<<19)
			}
			finished := make(chan struct{})
			var pagerErr error
			go func() {
				defer close(finished)
				pagerErr = presentGuideThroughPager(command, defaultGuideDependencies(), pager, guide)
			}()
			t.Cleanup(func() {
				// Also releases the viewer if a failing implementation orphans it.
				if err := os.WriteFile(filepath.Join(dir, "release"), nil, 0o600); err != nil {
					t.Error(err)
				}
				cancel()
				select {
				case <-finished:
				case <-time.After(10 * time.Second):
					t.Error("pager remained blocked after fixture cleanup")
				}
				if _, err := os.Stat(filepath.Join(dir, "started")); err == nil {
					cleanup, finishCleanup := context.WithTimeout(context.WithoutCancel(t.Context()), 5*time.Second)
					defer finishCleanup()
					waitPagerSignalFile(cleanup, t, filepath.Join(dir, "viewer-done"))
				}
			})
			waitPagerSignalFile(deadline, t, filepath.Join(dir, "started"))
			waitPagerSignalFile(deadline, t, filepath.Join(dir, "ready"))
			cancel()
			select {
			case <-finished:
			case <-deadline.Done():
				t.Fatal("pager cancellation remained blocked on the viewer's pipes")
			}
			if mode == "cooperative" {
				reaped, err := os.ReadFile(filepath.Join(dir, "reaped"))
				require.NoError(t, err, "wrapper must receive TERM and reap the viewer")
				require.Equal(t, "reaped\n", string(reaped))
				require.ErrorIs(t, pagerErr, context.Canceled)
			} else {
				var exitErr *exec.ExitError
				require.ErrorAs(t, pagerErr, &exitErr)
				status, ok := exitErr.Sys().(syscall.WaitStatus)
				require.True(t, ok)
				require.Equal(t, syscall.SIGKILL, status.Signal())
			}
		})
	}
}

func TestGuidePagerWaitsThroughTerminalInterrupts(t *testing.T) {
	t.Parallel()
	for _, interrupt := range []syscall.Signal{syscall.SIGINT, syscall.SIGQUIT} {
		t.Run(interrupt.String(), func(t *testing.T) {
			t.Parallel()
			directory := t.TempDir()
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			process := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestGuidePagerInterruptHelperProcess$", "--", "swys-pager-interrupt", "controller", directory)
			process.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
			process.Stdout = io.Discard
			process.Stderr = io.Discard
			if err := process.Start(); err != nil {
				t.Fatal(err)
			}
			defer func() {
				if err := syscall.Kill(-process.Process.Pid, syscall.SIGKILL); err != nil && !errors.Is(err, syscall.ESRCH) {
					t.Errorf("clean helper group: %v", err)
				}
			}()
			exited := make(chan error, 1)
			go func() { exited <- process.Wait() }()
			ready := waitPagerSignalFile(ctx, t, filepath.Join(directory, "ready"))
			pagerPID, err := strconv.Atoi(string(ready))
			if err != nil {
				t.Fatal(err)
			}
			if err := syscall.Kill(-process.Process.Pid, interrupt); err != nil {
				t.Fatal(err)
			}
			waitPagerSignalFile(ctx, t, filepath.Join(directory, "handled"))
			select {
			case err := <-exited:
				t.Fatalf("SwYS exited before its pager after %s: %v", interrupt, err)
			case <-time.After(100 * time.Millisecond):
			}
			if err := os.WriteFile(filepath.Join(directory, "release"), nil, 0o600); err != nil {
				t.Fatal(err)
			}
			waitPagerSignalFile(ctx, t, filepath.Join(directory, "reaped"))
			if err := syscall.Kill(pagerPID, 0); !errors.Is(err, syscall.ESRCH) {
				t.Fatalf("pager was not reaped: %v", err)
			}
			if err := process.Process.Signal(interrupt); err != nil {
				t.Fatal(err)
			}
			select {
			case err := <-exited:
				if err == nil || ctx.Err() != nil {
					t.Fatal("interrupt behavior was not restored after paging")
				}
			case <-ctx.Done():
				t.Fatal("interrupt behavior was not restored after paging")
			}
		})
	}
}

func waitPagerSignalFile(ctx context.Context, t *testing.T, path string) []byte {
	t.Helper()
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		contents, err := os.ReadFile(path)
		if err == nil && len(contents) > 0 {
			return contents
		}
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
		select {
		case <-ticker.C:
		case <-ctx.Done():
			t.Fatalf("wait for helper %s: %v", filepath.Base(path), ctx.Err())
		}
	}
}

func TestGuidePagerInterruptHelperProcess(t *testing.T) { //nolint:paralleltest // subprocess branch exits the test process
	marker := slices.Index(os.Args, "swys-pager-interrupt")
	if marker < 0 {
		t.Parallel()
		return
	}
	arguments := os.Args[marker+1:]
	if len(arguments) != 2 {
		os.Exit(90)
	}
	directory := arguments[1]
	switch arguments[0] {
	case "controller":
		root := &cobra.Command{Use: "swys"}
		root.AddCommand(&cobra.Command{Use: "net", Run: func(*cobra.Command, []string) {}})
		root.SetOut(io.Discard)
		root.SetErr(io.Discard)
		root.SetArgs([]string{"help", "net"})
		if err := help.RegisterGuides(root, fstest.MapFS{"guides/net.md": &fstest.MapFile{Data: []byte("# Net\n")}}); err != nil {
			t.Fatal(err)
		}
		help.Configure(root, help.Dependencies{
			Getenv: func(key string) (string, bool) {
				if key == "PAGER" {
					return "hold", true
				}
				return "", false
			},
			Terminal: func(io.Writer) (bool, int) { return true, 80 },
			Command: func(ctx context.Context, _ string, _ ...string) *exec.Cmd {
				return help.DefaultDependencies().Command(ctx, os.Args[0],
					"-test.run=^TestGuidePagerInterruptHelperProcess$", "--", "swys-pager-interrupt", "pager", directory)
			},
		}, nil)
		if err := root.Execute(); err != nil {
			os.Exit(91)
		}
		if err := os.WriteFile(filepath.Join(directory, "reaped"), []byte("done"), 0o600); err != nil {
			os.Exit(92)
		}
		time.Sleep(30 * time.Second)
		os.Exit(93)
	case "pager":
		interrupts := make(chan os.Signal, 1)
		signal.Notify(interrupts, syscall.SIGINT, syscall.SIGQUIT)
		if err := os.WriteFile(filepath.Join(directory, "ready"), []byte(strconv.Itoa(os.Getpid())), 0o600); err != nil {
			os.Exit(94)
		}
		<-interrupts
		if err := os.WriteFile(filepath.Join(directory, "handled"), []byte("handled"), 0o600); err != nil {
			os.Exit(95)
		}
		for {
			if _, err := os.Stat(filepath.Join(directory, "release")); err == nil {
				os.Exit(0)
			}
			time.Sleep(10 * time.Millisecond)
		}
	default:
		os.Exit(96)
	}
}
