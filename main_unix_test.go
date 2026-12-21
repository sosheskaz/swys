//go:build unix

package main

import (
	"bufio"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const runAsSwYSEnvironment = "SWYS_TEST_RUN_AS_SWYS"

// TestMain lets the tests below re-execute the test binary as the swys
// command, so real signals exercise the real main.
func TestMain(m *testing.M) {
	if arguments, ok := os.LookupEnv(runAsSwYSEnvironment); ok {
		if err := os.Unsetenv(runAsSwYSEnvironment); err != nil {
			panic(err)
		}
		os.Args = append([]string{"swys", "--no-config"}, strings.Fields(arguments)...)
		main()
		return
	}
	os.Exit(m.Run())
}

func TestSignalsEndTheProcessWithTheShellStatus(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name    string
		message string
		signal  syscall.Signal
		status  int
	}{
		{name: "interrupt", signal: syscall.SIGINT, message: "swys: interrupted", status: 130},
		{name: "terminate", signal: syscall.SIGTERM, message: "swys: terminated", status: 143},
		{name: "hangup", signal: syscall.SIGHUP, message: "swys: terminated", status: 129},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			process := exec.CommandContext(t.Context(), os.Args[0])
			process.Env = append(os.Environ(), runAsSwYSEnvironment+"=net listen 127.0.0.1:0 --verbose")
			stderr, err := process.StderrPipe()
			require.NoError(t, err)
			require.NoError(t, process.Start())
			watchdog := time.AfterFunc(20*time.Second, func() { _ = process.Process.Kill() }) //nolint:errcheck // the process may already have exited
			defer watchdog.Stop()

			// The listening diagnostic proves main installed its handler and
			// is now waiting for a peer.
			reader := bufio.NewReader(stderr)
			line, err := reader.ReadString('\n')
			require.NoError(t, err)
			require.True(t, strings.HasPrefix(line, "listening tcp "), "first stderr line: %q", line)
			require.NoError(t, process.Process.Signal(test.signal))
			remaining, err := io.ReadAll(reader)
			require.NoError(t, err)
			waitErr := process.Wait()

			var exitErr *exec.ExitError
			require.ErrorAs(t, waitErr, &exitErr)
			require.Equal(t, test.status, exitErr.ExitCode())
			assert.Equal(t, test.message, strings.TrimSpace(string(remaining)), "stderr after signal")
		})
	}
}

const editSignalDraft = "http.timeout = '7s'\n"

func TestConfigEditLetsEditorHandleCtrlC(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name      string
		terminate bool
	}{
		{name: "save after Ctrl-C"},
		{name: "SIGTERM after Ctrl-C", terminate: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			file := filepath.Join(dir, "config.toml")
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			process := exec.CommandContext(ctx, os.Args[0])
			process.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
			process.Cancel = func() error {
				err := syscall.Kill(-process.Process.Pid, syscall.SIGKILL)
				if errors.Is(err, syscall.ESRCH) {
					return os.ErrProcessDone
				}
				return err //nolint:wrapcheck // preserve the signal failure
			}
			process.Env = append(os.Environ(), runAsSwYSEnvironment+"=--no-config=false config edit --lock=true",
				"SWYS_CONFIG="+file, "TMPDIR="+dir,
				"VISUAL="+strconv.Quote(os.Args[0])+" -test.run=^TestConfigEditSignalEditor$ -- swys-edit-signal")
			in, err := process.StdinPipe()
			require.NoError(t, err)
			stderr, err := process.StderrPipe()
			require.NoError(t, err)
			require.NoError(t, process.Start())
			waited := false
			defer func() {
				if !waited {
					cancel()
					_ = process.Wait() //nolint:errcheck // reap the helper on assertion failures
				}
			}()

			reader := bufio.NewReader(stderr)
			line, err := reader.ReadString('\n')
			require.NoError(t, err, "editor startup: %s", line)
			require.Equal(t, "editor ready\n", line)
			require.NoError(t, syscall.Kill(-process.Process.Pid, syscall.SIGINT))
			line, err = reader.ReadString('\n')
			require.NoError(t, err, "editor did not handle Ctrl-C: %s", line)
			require.Equal(t, "editor handled Ctrl-C\n", line)
			// The two processes receive SIGINT independently. Let SwYS
			// process it while the editor is still waiting for input.
			time.Sleep(100 * time.Millisecond)

			if tc.terminate {
				require.NoError(t, process.Process.Signal(syscall.SIGTERM))
			} else {
				_, err = io.WriteString(in, "save\n")
				require.NoError(t, err)
				require.NoError(t, in.Close())
			}
			remaining, err := io.ReadAll(reader)
			require.NoError(t, err)
			waitErr := process.Wait()
			waited = true
			if tc.terminate {
				var exitErr *exec.ExitError
				require.ErrorAs(t, waitErr, &exitErr)
				assert.Equal(t, 143, exitErr.ExitCode(), "%s", remaining)
				assert.Equal(t, "swys: terminated", strings.TrimSpace(string(remaining)))
				assert.NoFileExists(t, file)
				return
			}
			require.NoError(t, waitErr, "%s", remaining)
			contents, err := os.ReadFile(file)
			require.NoError(t, err)
			assert.Equal(t, editSignalDraft, string(contents))
		})
	}
}

func TestConfigEditSignalEditor(t *testing.T) { //nolint:paralleltest // subprocess branch exits directly
	marker := slices.Index(os.Args, "swys-edit-signal")
	if marker < 0 {
		return
	}
	draft := os.Args[marker+1]
	received := make(chan os.Signal, 1)
	signal.Notify(received, os.Interrupt)
	_, err := os.Stderr.WriteString("editor ready\n")
	require.NoError(t, err)
	<-received
	_, err = os.Stderr.WriteString("editor handled Ctrl-C\n")
	require.NoError(t, err)
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	require.NoError(t, err)
	require.Equal(t, "save\n", line)
	require.NoError(t, os.WriteFile(draft, []byte(editSignalDraft), 0o600))
	signal.Stop(received)
	os.Exit(0)
}
