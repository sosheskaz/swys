package http_test

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestExampleHTTPFullAuto(t *testing.T) {
	t.Parallel()

	protocol := func(w http.ResponseWriter, r *http.Request) {
		writeHTTPTestString(t, w, r.Proto)
	}
	file := filepath.Join(t.TempDir(), "config.toml")
	_, _, err := executeRootStreams(t, "--config", file, "config", "set", "http.http", "fullauto")
	require.NoError(t, err)
	address, identity := startHTTP3Server(t, protocol)
	args := []string{
		"--config", file, "rest", address, "--ca", identity.caCert,
		"--servername", "localhost", "--timeout", "5s", "--trace",
	}
	body, trace, err := executeRootStreams(t, args...)
	require.NoError(t, err)
	require.Equal(t, "HTTP/3.0", body)
	require.Regexp(t, `(?m)^\s*http3 hint\s+disabled$`, trace)

	// A literal IP skips the query even when the setting is enabled.
	_, _, err = executeRootStreams(t, "--config", file, "config", "set", "network.http3-dns-hint", "true")
	require.NoError(t, err)
	_, trace, err = executeRootStreams(t, args...)
	require.NoError(t, err)
	require.Regexp(t, `(?m)^\s*http3 hint\s+skipped$`, trace)
	_, trace, err = executeRootStreams(t, append(args, "--http3-dns-hint=false")...)
	require.NoError(t, err)
	require.Regexp(t, `(?m)^\s*http3 hint\s+disabled$`, trace)

	_, _, err = executeRootStreams(t, "--config", file, "config", "set", "http.http3-dns-hint", "false")
	require.NoError(t, err)
	_, trace, err = executeRootStreams(t, args...)
	require.NoError(t, err)
	require.Regexp(t, `(?m)^\s*http3 hint\s+disabled$`, trace)

	server := httptest.NewServer(http.HandlerFunc(protocol))
	t.Cleanup(server.Close)
	body, trace, err = executeRootStreams(t, "http", server.URL, "--http", "fullauto", "--trace")
	require.NoError(t, err)
	require.Equal(t, "HTTP/1.1", body)
	require.NotContains(t, trace, "udp")
}
