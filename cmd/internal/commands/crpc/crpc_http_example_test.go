package crpc_test

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestExampleCRPCSelectHTTPVersion(t *testing.T) {
	t.Parallel()
	server, _ := elizaServer(t)
	output, diagnostics, err := run(t, nil, "crpc", server.URL, elizaService+"/Say",
		"--http", "2", "-d", `{"sentence":"hello"}`, "-v")
	require.NoError(t, err)
	assert.JSONEq(t, `{"sentence":"You said: hello"}`, output)
	assert.Contains(t, diagnostics, "Connect transport: HTTP/2.0")
}

func TestExampleCRPCReflectAndCallOverHTTP3(t *testing.T) {
	t.Parallel()
	handler, calls := elizaHandler(t)
	url, ca := serveHTTP3(t, handler)
	output, diagnostics, err := run(t, nil, "crpc", url, elizaService+"/Say",
		"--http", "3", "--ca", ca, "--reflect", "-d", `{"sentence":"hello"}`, "-v")
	require.NoError(t, err)
	assert.JSONEq(t, `{"sentence":"You said: hello"}`, output)
	assert.EqualValues(t, 1, calls.Load())
	assert.Contains(t, diagnostics, "Connect reflection transport: HTTP/3.0")
	assert.Contains(t, diagnostics, "Connect transport: HTTP/3.0")
}
