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
	body, _, err := executeRootStreams(t, "--config", file, "rest", address,
		"--ca", identity.caCert, "--servername", "localhost", "--timeout", "5s")
	require.NoError(t, err)
	require.Equal(t, "HTTP/3.0", body)

	server := httptest.NewServer(http.HandlerFunc(protocol))
	t.Cleanup(server.Close)
	body, trace, err := executeRootStreams(t, "http", server.URL, "--http", "fullauto", "--trace")
	require.NoError(t, err)
	require.Equal(t, "HTTP/1.1", body)
	require.NotContains(t, trace, "udp")
}
