package http_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sosheskaz/swys/cmd/internal/testcmd"
)

func TestExampleHTTPConfiguredDefaults(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "config.toml")
	require.NoError(t, os.WriteFile(path, []byte(`[http]
method = "OPTIONS"
stdin = "never"
input-encoding = "hex"
`), 0o600))
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeHTTPTestString(t, w, r.Method)
	}))
	t.Cleanup(server.Close)

	for _, test := range []struct {
		want string
		args []string
	}{
		{"OPTIONS", nil},
		{"POST", []string{"--data", "6869"}},
		{"POST", []string{"--form", "q=hello"}},
		{"PUT", []string{"--method", "PUT", "--input", "-"}},
	} {
		args := append([]string{"--config", path, "http", server.URL}, test.args...)
		output, stderr, err := testcmd.RunStreams(t, newRootCmd(), strings.NewReader("6869"), args...)
		require.NoError(t, err, "%v: %s", args, stderr)
		require.Equal(t, test.want, string(output), "%v", args)
	}
}

func TestExampleHTTPConfiguredVersion(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "config.toml")
	_, _, err := executeRootStreams(t, "--config", path, "config", "set", "network.http", "3")
	require.NoError(t, err)

	protocol := func(w http.ResponseWriter, r *http.Request) {
		writeHTTPTestString(t, w, r.Proto)
	}
	address, identity := startHTTP3Server(t, protocol)
	body, _, err := executeRootStreams(t, "--config", path, "rest", address,
		"--ca", identity.caCert, "--servername", "localhost", "--timeout", "5s")
	require.NoError(t, err)
	require.Equal(t, "HTTP/3.0", body)

	server := httptest.NewServer(http.HandlerFunc(protocol))
	t.Cleanup(server.Close)
	_, _, err = executeRootStreams(t, "--config", path, "http", server.URL)
	require.ErrorIs(t, err, errInvalidHTTPFlags)
	_, _, err = executeRootStreams(t, "--config", path, "config", "set", "http.http", "1.1")
	require.NoError(t, err)
	body, _, err = executeRootStreams(t, "--config", path, "rest", server.URL)
	require.NoError(t, err)
	require.Equal(t, "HTTP/1.1", body)
	_, _, err = executeRootStreams(t, "--config", path, "http", server.URL, "--http", "3")
	require.ErrorIs(t, err, errInvalidHTTPFlags)
	body, _, err = executeRootStreams(t, "--config", path, "http", server.URL, "--http", "auto")
	require.NoError(t, err)
	require.Equal(t, "HTTP/1.1", body)
}

func TestHTTPConfiguredOutputFollowsSelection(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "config.toml")
	require.NoError(t, os.WriteFile(path, []byte("[http]\nselect = 'response'\nformat = 'plain'\n"), 0o600))
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		writeHTTPTestString(t, w, "only the body")
	}))
	t.Cleanup(server.Close)

	args := []string{"--config", path, "http", server.URL}
	output, _, err := executeRootStreams(t, args...)
	require.NoError(t, err)
	require.Contains(t, output, "HTTP/1.1 200 OK")
	for _, flags := range [][]string{{"--select", "body"}, {"--format", "raw"}} {
		output, _, err = executeRootStreams(t, append(args, flags...)...)
		require.NoError(t, err)
		require.Equal(t, "only the body", output)
	}
}

func TestGlobalFormatOnlyAppliesToHTTPReports(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "config.toml")
	require.NoError(t, os.WriteFile(path, []byte("global.format = 'json'\n"), 0o600))
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		writeHTTPTestString(t, w, "only the body")
	}))
	t.Cleanup(server.Close)
	args := []string{"--config", path, "http", server.URL}
	output, _, err := executeRootStreams(t, args...)
	require.NoError(t, err)
	require.Equal(t, "only the body", output)
	output, _, err = executeRootStreams(t, append(args, "--select", "response")...)
	require.NoError(t, err)
	require.True(t, json.Valid([]byte(output)), "%s", output)
}
