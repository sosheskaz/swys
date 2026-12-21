package cmd

import (
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sosheskaz/swys/cmd/internal/cli/commandio"
)

func TestKeyPublicMalformedBase64PreservesExistingOutput(t *testing.T) {
	t.Parallel()
	privatePEM, _, err := executeRootStreams(t, "cert", "keygen")
	require.NoError(t, err)
	privateBytes := []byte(privatePEM)
	for len(privateBytes)%3 == 0 {
		privateBytes = append(privateBytes, '\n')
	}
	encodedPrivate := base64.StdEncoding.EncodeToString(privateBytes)
	require.True(t, strings.HasSuffix(encodedPrivate, "="), "test setup produced unpadded base64 input %q", encodedPrivate)

	rootCmd := newRootCmd()
	// A second padded segment decodes to whitespace, so the key parser accepts
	// it if the shared decoder mistakenly treats padding as a chunk delimiter.
	rootCmd.SetIn(&sequenceReader{chunks: [][]byte{[]byte(encodedPrivate), []byte("Cg==")}})
	outputPath := filepath.Join(t.TempDir(), "public.pem")
	require.NoError(t, os.WriteFile(outputPath, []byte("preserve"), 0o600))
	_, _, err = executeRootCommandStreams(
		t,
		rootCmd,
		"cert", "key-public", "--input-encoding", "base64", "--output", outputPath,
	)
	if err == nil {
		t.Error("cert key-public accepted base64 data after terminal padding")
	}
	got, readErr := os.ReadFile(outputPath)
	require.NoError(t, readErr)
	assert.Equal(t, "preserve", string(got), "output after malformed input")
}

type sequenceReader struct {
	err    error
	chunks [][]byte
}

func (r *sequenceReader) Read(buffer []byte) (int, error) {
	if len(r.chunks) == 0 {
		if r.err != nil {
			return 0, r.err
		}
		return 0, io.EOF
	}
	n := copy(buffer, r.chunks[0])
	r.chunks[0] = r.chunks[0][n:]
	if len(r.chunks[0]) == 0 {
		r.chunks = r.chunks[1:]
	}
	return n, nil
}

func TestHashRejectsSameFileAndHardLinkWithoutTruncation(t *testing.T) {
	t.Parallel()

	for _, hardLink := range []bool{false, true} {
		name := map[bool]string{false: "same path", true: "hard link"}[hardLink]
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			directory := t.TempDir()
			inputPath := filepath.Join(directory, "input")
			outputPath := inputPath
			original := []byte("do not truncate")
			require.NoError(t, os.WriteFile(inputPath, original, 0o600))
			if hardLink {
				outputPath = filepath.Join(directory, "alias")
				if err := os.Link(inputPath, outputPath); err != nil {
					t.Skipf("create hard link: %v", err)
				}
			}
			_, _, err := executeRootStreams(t, "hash", "sha256", "--input", inputPath, "--output", outputPath)
			require.ErrorIs(t, err, commandio.ErrSameInputOutput)
			contents, readErr := os.ReadFile(inputPath)
			require.NoError(t, readErr)
			assert.Equal(t, original, contents, "input contents after rejection")
		})
	}
}

func TestHashProtectsSelectedFileBackedStdin(t *testing.T) {
	t.Parallel()
	target := filepath.Join(t.TempDir(), "message")
	const original = "message to hash"
	require.NoError(t, os.WriteFile(target, []byte(original), 0o600))
	input, err := os.Open(target)
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, input.Close()) })

	root := NewCommandWithoutConfig()
	root.SetIn(input)
	_, _, err = executeRootCommandStreams(t, root, "hash", "sha256", "--input-encoding", "raw", "--output", target)
	require.ErrorIs(t, err, commandio.ErrSameInputOutput)
	contents, err := os.ReadFile(target)
	require.NoError(t, err)
	assert.Equal(t, original, string(contents))
}

func TestOutputChecksOpenedFileAfterInputPreparation(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	original := filepath.Join(dir, "input")
	destination := filepath.Join(dir, "output")
	require.NoError(t, os.WriteFile(original, []byte("preserve"), 0o600))
	input, err := os.Open(original)
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, input.Close()) })
	before, err := input.Stat()
	require.NoError(t, err)

	// Preparation publishes a second name for its input after pathname preflight.
	// Opening the output must still compare the live file identities.
	lifecycle := commandio.NewLifecycle()
	command := &cobra.Command{Use: "prepare", PreRunE: lifecycle.PreRun, Run: func(*cobra.Command, []string) {}}
	commandio.AddRootFlags(command)
	lifecycle.Register(command, commandio.Behavior{
		SupportsInput: true, SupportsOutput: true,
		Prepare: func(*cobra.Command, io.Reader) ([]byte, error) {
			return []byte("result"), os.Link(original, destination)
		},
	})
	command.SetIn(input)
	args := []string{"--output", destination}
	if runtime.GOOS != "windows" {
		args = append(args, "--mode", "0640")
	}
	_, _, err = executeRootCommandStreams(t, command, args...)
	require.ErrorIs(t, err, commandio.ErrSameInputOutput)
	contents, err := os.ReadFile(destination)
	require.NoError(t, err)
	assert.Equal(t, "preserve", string(contents))
	after, err := input.Stat()
	require.NoError(t, err)
	assert.Equal(t, before.Mode(), after.Mode())
}

// Reading the fixture credential takes place after request-path validation and
// before the selected request file opens.
type linkRequestOnRead struct{ input, output string }

func (r linkRequestOnRead) Read(buf []byte) (int, error) {
	if err := os.Link(r.input, r.output); err != nil {
		return 0, fmt.Errorf("create fixture output alias: %w", err)
	}
	return copy(buf, "x"), io.EOF
}

func TestPreparedCommandsRejectNewAliasWhenOpeningRequest(t *testing.T) {
	t.Parallel()
	var calls atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		http.Error(w, "unexpected request", http.StatusBadRequest)
	}))
	server.Config.Protocols = new(http.Protocols)
	server.Config.Protocols.SetHTTP1(true)
	server.Config.Protocols.SetUnencryptedHTTP2(true)
	server.Start()
	t.Cleanup(func() {
		server.Close()
		assert.Zero(t, calls.Load(), "request sent despite file collision")
	})
	for name, command := range map[string][]string{
		"Connect client": {"crpc", server.URL + "/example.Echo/Send", "--stream", "client", "-i", ""},
		"Connect bidi":   {"crpc", server.URL + "/example.Echo/Send", "--stream", "bidi", "-i", ""},
		"gRPC":           {"grpc", server.Listener.Addr().String(), "example.Echo/Send", "--plaintext", "-i", ""},
		"HTTP":           {"http", server.URL, "-i", ""},
		"HTTP multipart": {"http", server.URL, "--file", "document="},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			input, output := filepath.Join(dir, "input"), filepath.Join(dir, "output")
			const message = `{"text":"original"}`
			require.NoError(t, os.WriteFile(input, []byte(message), 0o600))
			root := newRootCmd()
			root.SetIn(linkRequestOnRead{input: input, output: output})
			command[len(command)-1] += input
			command = append(command, "--auth-bearer-file", "-", "--insecure-cleartext-auth", "-o", output)
			_, _, err := executeRootCommandStreams(t, root, command...)
			require.ErrorIs(t, err, commandio.ErrSameInputOutput)
			content, err := os.ReadFile(output)
			require.NoError(t, err)
			if string(content) != message {
				t.Errorf("request changed to %q", content)
			}
		})
	}
}
