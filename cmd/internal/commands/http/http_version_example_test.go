package http_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestExampleHTTPVersion(t *testing.T) {
	t.Parallel()

	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeHTTPTestString(t, w, r.Proto)
	}))
	server.EnableHTTP2 = true
	server.StartTLS()
	t.Cleanup(server.Close)

	stdout, _, err := executeRootStreams(t, "http", server.URL, "--http", "auto", "--insecure-no-verify")
	require.NoError(t, err)
	assert.Equal(t, "HTTP/2.0", stdout)

	stdout, _, err = executeRootStreams(t, "rest", server.URL, "--http", "1.1", "--insecure-no-verify")
	require.NoError(t, err)
	assert.Equal(t, "HTTP/1.1", stdout)
}

func TestExampleHTTPCleartextVersion(t *testing.T) {
	t.Parallel()

	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeHTTPTestString(t, w, r.Proto)
	}))
	server.Config.Protocols = new(http.Protocols)
	server.Config.Protocols.SetHTTP1(true)
	server.Config.Protocols.SetUnencryptedHTTP2(true)
	server.Start()
	t.Cleanup(server.Close)

	stdout, _, err := executeRootStreams(t, "http", server.URL)
	require.NoError(t, err)
	assert.Equal(t, "HTTP/1.1", stdout)

	stdout, _, err = executeRootStreams(t, "http", server.URL, "--http", "2")
	require.NoError(t, err)
	assert.Equal(t, "HTTP/2.0", stdout)
}
