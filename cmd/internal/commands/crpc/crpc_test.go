package crpc_test

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sosheskaz/swys/cmd/internal/cli/certinput"
	"github.com/sosheskaz/swys/cmd/internal/cli/commandio"
	"github.com/sosheskaz/swys/cmd/internal/testcmd"
)

func TestCRPCNegotiatesHTTPSWithHTTP1Fallback(t *testing.T) {
	t.Parallel()
	for _, protocol := range []string{"HTTP/1.1", "HTTP/2.0"} {
		t.Run(protocol, func(t *testing.T) {
			t.Parallel()
			server := echoServer(t, true, protocol == "HTTP/2.0")
			ca := filepath.Join(t.TempDir(), "ca.pem")
			require.NoError(t, os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0o600))
			_, port, err := net.SplitHostPort(server.Listener.Addr().String())
			require.NoError(t, err)
			// A different dial address must retain URL identity for certificate verification.
			host := net.JoinHostPort("127.0.0.2", port)
			output, diagnostics, err := run(t, nil, "crpc", host+echoMethod,
				"--resolve", host+":127.0.0.1", "--servername", "example.com", "--ca", ca, "-d", `{}`, "-v")
			require.NoError(t, err)
			assert.JSONEq(t, `{}`, output)
			assert.Contains(t, diagnostics, "Connect transport: "+protocol)
			assert.Contains(t, diagnostics, "verified=true")
		})
	}
}

func TestCRPCPreservesRoutingAndEncodedIO(t *testing.T) {
	t.Parallel()
	seen := make(chan string, 2)
	server := httptest.NewServer(http.HandlerFunc(func(output http.ResponseWriter, request *http.Request) {
		seen <- request.RequestURI
		assert.Equal(t, "application/json", request.Header.Get("Content-Type"))
		assert.Equal(t, "1", request.Header.Get("Connect-Protocol-Version"))
		assert.Equal(t, "Bearer example", request.Header.Get("Authorization"))
		output.Header().Set("Content-Type", "application/json")
		_, err := io.Copy(output, request.Body)
		assert.NoError(t, err)
	}))
	t.Cleanup(server.Close)
	const message = `{"count":9007199254740993}`
	input := filepath.Join(t.TempDir(), "request.b64")
	require.NoError(t, os.WriteFile(input, []byte(base64.StdEncoding.EncodeToString([]byte(message))), 0o600))
	for _, target := range [][]string{{server.URL + "/tenant%2Fone" + echoMethod}, {server.URL + "/tenant%2Fone/", strings.TrimPrefix(echoMethod, "/")}} {
		args := append([]string{"crpc"}, target...)
		args = append(args, "-i", input, "--input-encoding", "base64", "-e", "base64", "-H", "Authorization: Bearer example")
		output, _, err := run(t, nil, args...)
		require.NoError(t, err)
		decoded, err := base64.StdEncoding.DecodeString(output)
		require.NoError(t, err)
		assert.Equal(t, message+"\n", string(decoded))
		assert.Equal(t, "/tenant%2Fone"+echoMethod, <-seen)
	}
}

func TestCRPCRejectsInvalidRequestBeforeIO(t *testing.T) {
	t.Parallel()
	for _, flags := range [][]string{
		{"-d", "{}", "-i", "-"},
		{"--stdin", "sometimes"},
		{"-d", "{}", "--stdin", "always"},
		{"--wait", "-1s"},
		{"--stream", "invalid"},
		{"--timeout", "-1s"},
		{"--connect-timeout", "-1s"},
		{"--max-message-size", "0"},
		{"--format", "text"},
		{"--ca", "missing"},
		{"-k", "missing"},
		{"--resolve", "invalid"},
		{"-H", "bad header: value"},
		{"-H", "content-type: text/html"},
		{"-H", "Connect-Protocol-Version: 2"},
		{"-H", "X-Value: a\nb"},
		{"-d", ""},
		{"-d", "{} {}"},
		{"-d", `{"a":1,"a":2}`},
	} {
		t.Run(strings.Join(flags, " "), func(t *testing.T) {
			t.Parallel()
			output := filepath.Join(t.TempDir(), "preserved")
			require.NoError(t, os.WriteFile(output, []byte("existing"), 0o600))
			input := &unexpectedInput{t: t}
			args := append([]string{"crpc", "http://127.0.0.1:1" + echoMethod, "-o", output}, flags...)
			_, _, err := run(t, input, args...)
			require.Error(t, err)
			contents, err := os.ReadFile(output)
			require.NoError(t, err)
			assert.Equal(t, "existing", string(contents))
		})
	}
}

func TestCRPCRejectsExplicitInputOutputAliasBeforeRPC(t *testing.T) {
	t.Parallel()
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls.Add(1) }))
	t.Cleanup(server.Close)
	dir := t.TempDir()
	input, output := filepath.Join(dir, "input"), filepath.Join(dir, "output")
	const message = `{"text":"original"}`
	require.NoError(t, os.WriteFile(input, []byte(message), 0o600))
	require.NoError(t, os.Link(input, output))

	_, _, err := run(t, nil, "crpc", server.URL+echoMethod, "--reflect", "-i", input, "-o", output)
	require.ErrorIs(t, err, certinput.ErrPathCollision)
	assert.Zero(t, calls.Load())
	content, err := os.ReadFile(input)
	require.NoError(t, err)
	if string(content) != message {
		t.Errorf("request changed to %q", content)
	}
}

func TestCRPCProtectsTheRequestFileOpenedAfterPreflight(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	input, output := filepath.Join(dir, "input"), filepath.Join(dir, "output")
	next := filepath.Join(dir, "next")
	const message = `{"text":"actual request"}`
	require.NoError(t, os.WriteFile(input, []byte("{}"), 0o600))
	require.NoError(t, os.WriteFile(next, []byte(message), 0o600))
	before, err := os.Stat(next)
	require.NoError(t, err)

	// Reflection runs after pathname preflight and before the request file opens.
	// By the time the response arrives, the actual request exists only at output.
	swap := sync.OnceValue(func() error {
		if err := os.Rename(input, filepath.Join(dir, "preflight")); err != nil {
			return fmt.Errorf("move fixture input: %w", err)
		}
		if err := os.Rename(next, input); err != nil {
			return fmt.Errorf("install fixture input: %w", err)
		}
		return nil
	})
	handler, methods := schemaHandler(t, schemaSet(false), "")
	server := startSchemaServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var moveErr error
		if r.URL.Path == echoMethod {
			moveErr = os.Rename(input, output)
		} else {
			moveErr = swap()
		}
		if !assert.NoError(t, moveErr) {
			http.Error(w, "fixture file move failed", http.StatusInternalServerError)
			return
		}
		handler.ServeHTTP(w, r)
	}))
	args := []string{"crpc", server.URL + echoMethod, "--reflect", "-i", input, "-o", output}
	if runtime.GOOS != "windows" {
		args = append(args, "--mode", "0640")
	}
	_, _, err = run(t, nil, args...)
	require.ErrorIs(t, err, commandio.ErrSameInputOutput)
	assert.EqualValues(t, 1, methods.Load())
	content, err := os.ReadFile(output)
	require.NoError(t, err)
	if string(content) != message {
		t.Errorf("request changed to %q", content)
	}
	after, err := os.Stat(output)
	require.NoError(t, err)
	assert.Equal(t, before.Mode(), after.Mode())
}

func TestCRPCFailurePreservesOutputAndDoesNotFollowRedirects(t *testing.T) {
	t.Parallel()
	var followed atomic.Bool
	destination := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { followed.Store(true) }))
	t.Cleanup(destination.Close)
	for _, response := range []struct {
		name, contentType, body string
		status                  int
	}{
		{"redirect", "text/plain", "moved", http.StatusTemporaryRedirect},
		{"RPC failure", "application/json", `{"code":"invalid_argument","message":"bad\nConnect transport: forged"}`, http.StatusBadRequest},
		{"HTML proxy", "text/html", "<html>not an RPC server</html>", http.StatusOK},
		{"malformed JSON", "application/json", "{} {}", http.StatusOK},
	} {
		t.Run(response.name, func(t *testing.T) {
			t.Parallel()
			server := httptest.NewServer(http.HandlerFunc(func(output http.ResponseWriter, _ *http.Request) {
				output.Header().Set("Content-Type", response.contentType)
				output.Header().Set("Location", destination.URL)
				output.WriteHeader(response.status)
				_, err := io.WriteString(output, response.body)
				assert.NoError(t, err)
			}))
			t.Cleanup(server.Close)
			path := filepath.Join(t.TempDir(), "output")
			require.NoError(t, os.WriteFile(path, []byte("existing"), 0o600))
			_, diagnostics, err := run(t, nil, "crpc", server.URL+echoMethod, "-d", "{}", "-o", path, "-v")
			require.Error(t, err)
			assert.NotContains(t, err.Error(), "\nConnect transport: forged")
			assert.NotContains(t, diagnostics, "\nConnect transport: forged")
			assert.False(t, followed.Load())
			data, err := os.ReadFile(path)
			require.NoError(t, err)
			assert.Equal(t, "existing", string(data))
		})
	}
}

func TestCRPCMessageSizeBoundaries(t *testing.T) {
	t.Parallel()
	const limit = 32
	for _, size := range []int{limit - 1, limit, limit + 1} {
		t.Run(strconv.Itoa(size), func(t *testing.T) {
			t.Parallel()
			message := `"` + strings.Repeat("x", size-2) + `"`
			server := httptest.NewServer(http.HandlerFunc(func(output http.ResponseWriter, _ *http.Request) {
				output.Header().Set("Content-Type", "application/json")
				_, err := io.WriteString(output, message)
				assert.NoError(t, err)
			}))
			t.Cleanup(server.Close)
			for _, input := range []string{`{}`, message} {
				output, _, err := run(t, nil, "crpc", server.URL+echoMethod, "-d", input, "--max-message-size", "32")
				if size > limit {
					require.Error(t, err)
					assert.Empty(t, output)
				} else {
					require.NoError(t, err)
					assert.Equal(t, message+"\n", output)
				}
			}
		})
	}
}

func TestCRPCJSONOutputEscapesTerminalControls(t *testing.T) {
	t.Parallel()
	// Valid JSON may carry raw C1 and bidi controls in member names, string
	// values, and directly after an escaped backslash.
	const message = "{\"text\": \"\u0080\u0085\u009b31m\u009f\", " +
		"\"\u202ename\": [\"\\\\\u061c\", \"\u200e\u200f\u202a\u202e\u2066\u2069\"]}"
	server := httptest.NewServer(http.HandlerFunc(func(output http.ResponseWriter, request *http.Request) {
		if request.Header.Get("Content-Type") != "application/connect+json" {
			output.Header().Set("Content-Type", "application/json")
			_, err := io.WriteString(output, message)
			assert.NoError(t, err)
			return
		}
		output.Header().Set("Content-Type", "application/connect+json")
		for _, frame := range []struct {
			data  string
			flags byte
		}{{message, 0}, {"{}", 2}} {
			envelope := binary.BigEndian.AppendUint32([]byte{frame.flags}, uint32(len(frame.data)))
			_, err := output.Write(append(envelope, frame.data...))
			assert.NoError(t, err)
		}
	}))
	t.Cleanup(server.Close)
	var want any
	require.NoError(t, json.Unmarshal([]byte(message), &want))
	for _, test := range []struct {
		name  string
		flags []string
	}{
		{"unary json", nil},
		{"unary jsonl", []string{"--format", "jsonl"}},
		{"server stream", []string{"--stream", "server"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			output, _, err := run(t, nil, append([]string{"crpc", server.URL + echoMethod, "-d", "{}"}, test.flags...)...)
			require.NoError(t, err)
			testcmd.AssertNoRawTerminalControls(t, output)
			var got any
			require.NoError(t, json.Unmarshal([]byte(output), &got), "decode %q", output)
			assert.Equal(t, want, got)
		})
	}
}

type unexpectedInput struct{ t *testing.T }

func (input *unexpectedInput) Read([]byte) (int, error) {
	input.t.Error("invalid options consumed input")
	return 0, io.EOF
}
