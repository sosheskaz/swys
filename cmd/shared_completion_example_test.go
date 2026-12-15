package cmd

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestExampleBashCompletionWritesFile(t *testing.T) {
	t.Parallel()
	outputPath := filepath.Join(t.TempDir(), "swys.bash")
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	process := newNetPipeProcess(ctx, "completion", "bash", "--output", outputPath)
	var stdout, stderr bytes.Buffer
	process.Stdout = &stdout
	process.Stderr = &stderr
	require.NoError(t, process.Run(), "generate Bash completion; stderr: %s", stderr.String())
	assert.Empty(t, stdout.Bytes(), "completion script leaked to stdout")
	assert.Empty(t, stderr.String())
	script, err := os.ReadFile(outputPath)
	require.NoError(t, err)
	assert.Contains(t, string(script), "# bash completion V2 for swys")
}

func TestGeneratedBashCompletionDebugOmitsCommandLine(t *testing.T) {
	t.Parallel()
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("Bash is unavailable")
	}
	script, _, err := executeRootStreams(t, "completion", "bash", "--no-descriptions")
	require.NoError(t, err)
	dir := t.TempDir()
	scriptPath := filepath.Join(dir, "swys.bash")
	debugPath := filepath.Join(dir, "completion.log")
	require.NoError(t, os.WriteFile(scriptPath, []byte(script), 0o600))
	// Supply the words normally set by bash-completion, then use the generated
	// entry point and the real SwYS completion handler.
	process := exec.CommandContext(t.Context(), bash, "--noprofile", "--norc", "-c", `
source "$1" || exit
swys() { "$TEST_BINARY" -test.run='^TestAESNetPipeCommandProcess$' -- "$@"; }
_init_completion() {
    words=(swys http --header X-Test:swys-completion-input --select bo)
    cword=5
    cur=bo
}
__start_swys
printf '%s\n' "${COMPREPLY[@]}"
`, "bash", scriptPath)
	process.Env = append(os.Environ(), "TEST_BINARY="+os.Args[0], "SWYS_NET_PIPE_COMMAND_PROCESS=1",
		"BASH_COMP_DEBUG_FILE="+debugPath)
	output, err := process.Output()
	require.NoError(t, err)
	assert.Contains(t, strings.Fields(string(output)), "body")
	debug, err := os.ReadFile(debugPath)
	require.NoError(t, err)
	assert.Contains(t, string(debug), "starting completion logic")
	assert.NotContains(t, string(debug), "swys-completion-input")
}

func TestGeneratedCompletionDebugUsesStaticMessages(t *testing.T) {
	t.Parallel()
	for _, shell := range []string{"bash", "fish", "powershell", "zsh"} {
		t.Run(shell, func(t *testing.T) {
			t.Parallel()
			script, _, err := executeRootStreams(t, "completion", shell)
			require.NoError(t, err)
			assert.Contains(t, script, "starting completion logic")
			// Inspect the generated artifact even on hosts without this shell.
			for line := range strings.Lines(script) {
				if shell == "powershell" && strings.TrimSpace(line) == "$null" {
					t.Fatal("bare $null emits a spurious pipeline object")
				}
				args, ok := strings.CutPrefix(strings.TrimSpace(line), "__swys_debug ")
				if ok && strings.ContainsAny(args, "$`") {
					t.Fatalf("debug message expands shell values: %s", args)
				}
			}
		})
	}
}

func TestGeneratedPowerShellCompletionEmitsOnlyCandidates(t *testing.T) {
	t.Parallel()
	shell, err := exec.LookPath("pwsh")
	if err != nil {
		shell, err = exec.LookPath("powershell")
		if err != nil {
			t.Skip("PowerShell is unavailable")
		}
	}
	script, _, err := executeRootStreams(t, "completion", "powershell")
	require.NoError(t, err)
	dir := t.TempDir()
	scriptPath := filepath.Join(dir, "completion.ps1")
	debugPath := filepath.Join(dir, "completion.log")
	require.NoError(t, os.WriteFile(scriptPath, []byte(script), 0o600))
	process := exec.CommandContext(t.Context(), shell, "-NoProfile", "-NonInteractive", "-Command", `
$ErrorActionPreference = 'Stop'
. $env:SWYS_COMPLETION_SCRIPT
function swys { 'body'; ':4' }
function Get-PSReadLineKeyHandler { [pscustomobject]@{Key='Tab'; Function='TabCompleteNext'} }
$line = 'swys http --header X-Test:swys-completion-input --select bo'
$ast = [System.Management.Automation.Language.Parser]::ParseInput($line, [ref]$null, [ref]$null)
$commandAst = $ast.EndBlock.Statements[0].PipelineElements[0]
$items = @(& ${__swysCompleterBlock} 'bo' $commandAst $line.Length)
if ($items.Count -ne 1 -or $items[0].CompletionText -ne 'body') { exit 1 }
if ((Get-Content $env:BASH_COMP_DEBUG_FILE -Raw).Contains('swys-completion-input')) { exit 2 }
`)
	process.Env = append(os.Environ(), "SWYS_COMPLETION_SCRIPT="+scriptPath, "BASH_COMP_DEBUG_FILE="+debugPath)
	output, err := process.CombinedOutput()
	require.NoError(t, err, "%s", output)
}

func TestExampleSharedPermissionCompletion(t *testing.T) {
	t.Parallel()
	output := executeSharedCompletion(t, "__complete", "aes", "keygen", "--mode", "06")
	for _, candidate := range []string{"0600\towner read/write", "0640\towner read/write and group read", "0644\towner read/write and group/world read"} {
		assert.Contains(t, output, candidate+"\n")
	}
	assert.True(t, strings.HasSuffix(output, ":4\n"), "completion = %q, want no file fallback", output)
}

func TestSharedMalformedCompletionRequestsAreQuiet(t *testing.T) {
	t.Parallel()
	const marker = "SWYS_INERT_COMPLETION_MARKER"
	const debugSentinel = "debug sentinel\n"
	for _, test := range []struct {
		name     string
		args     []string
		trailing []string
	}{
		{
			name:     "typed flag error",
			args:     []string{"__complete", "http", "--header", "X-SwYS-Test: " + marker},
			trailing: []string{"--follow=not-a-boolean"},
		},
		{
			name: "unknown completed flag",
			args: []string{"__completeNoDesc", "hash", "sha256"}, trailing: []string{"--unknown=" + marker},
		},
		{
			name: "missing value before pending input",
			args: []string{"__complete", "grpc", "127.0.0.1:1", "--header", "X-SwYS-Test: " + marker},
			// The dangling flag must keep taking a value; a boolean would parse.
			trailing: []string{"--format", "--input"},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			directory := t.TempDir()
			outputPath := filepath.Join(directory, "output")
			debugPath := filepath.Join(directory, "completion-debug")
			require.NoError(t, os.WriteFile(outputPath, []byte("preserve"), 0o600))
			require.NoError(t, os.WriteFile(debugPath, []byte(debugSentinel), 0o600))
			args := append([]string{}, test.args...)
			args = append(args, "--input", filepath.Join(directory, "missing"), "--output", outputPath)
			args = append(args, test.trailing...)
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			process := newNetPipeProcess(ctx, append(args, "")...)
			process.Env = append(process.Env, "BASH_COMP_DEBUG_FILE="+debugPath)
			var stdout, stderr bytes.Buffer
			process.Stdout = &stdout
			process.Stderr = &stderr
			require.NoError(t, process.Run(), "completion process; stderr: %s", stderr.String())
			assert.Equal(t, ":4\n", stdout.String(), "malformed completion must suppress filesystem fallback")
			assert.Empty(t, stderr.String(), "malformed completion must not emit OS stderr diagnostics")
			debug, err := os.ReadFile(debugPath)
			require.NoError(t, err)
			assert.Equal(t, debugSentinel, string(debug), "malformed completion must not append arguments to debug logs")
			contents, err := os.ReadFile(outputPath)
			require.NoError(t, err)
			assert.Equal(t, []byte("preserve"), contents)
		})
	}
}

func executeSharedCompletion(t *testing.T, args ...string) string {
	t.Helper()
	output, _, err := executeRootStreams(t, args...)
	require.NoError(t, err)
	return output
}
