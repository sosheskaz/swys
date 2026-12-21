package http_test

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestExampleHTTP3(t *testing.T) {
	t.Parallel()

	address, identity := startHTTP3Server(t, func(writer http.ResponseWriter, request *http.Request) {
		writeHTTPTestString(t, writer, request.Proto)
	})

	stdout, stderr, err := executeRootStreams(t,
		"rest", address, "--http", "3", "--ca", identity.caCert, "--servername", "localhost",
	)
	require.NoError(t, err)
	assert.Equal(t, "HTTP/3.0", stdout)
	assert.Empty(t, stderr)
}
