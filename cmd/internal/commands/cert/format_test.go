package cert

import (
	"bytes"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sosheskaz/swys/cmd/internal/cli/commandio"
	"github.com/sosheskaz/swys/cmd/internal/testcmd"
	"github.com/sosheskaz/swys/internal/asym"
)

func TestCertificatePEMEscapesVerificationDiagnostics(t *testing.T) {
	t.Parallel()
	info := &asym.CertInfo{RawDER: testcmd.NewTLSCertificateChain(t).Certificate[0], VerifyError: "bad\x1b[2J\r\nname"}
	var output, diagnostics bytes.Buffer
	command := &cobra.Command{}
	command.SetOut(&output)
	command.SetErr(&diagnostics)
	require.NoError(t, (&asym.PEMFormatter{}).FormatReport(&asym.CertificateReport{Certificates: []*asym.CertInfo{info}}, command.OutOrStdout()))
	require.NoError(t, (asym.CertificateVerification{Error: info.VerifyError}).WriteText(command.ErrOrStderr()))
	assert.Equal(t, "certificate verification: not verified: bad\\x1b[2J\\r\\nname\n", diagnostics.String())
	block, rest := pem.Decode(output.Bytes())
	require.NotNil(t, block, "PEM certificate changed")
	assert.Equal(t, info.RawDER, block.Bytes, "PEM certificate changed")
	assert.Empty(t, strings.TrimSpace(string(rest)), "PEM certificate changed")
}

var errTestWriteFailed = errors.New("write failed")

func TestWriteKeyBytesPreservesIOErrors(t *testing.T) {
	t.Parallel()
	writeCommand := &cobra.Command{}
	writeCommand.SetOut(keyFailingWriter{err: errTestWriteFailed})
	require.ErrorIs(t, writeKeyBytes(writeCommand, []byte("key"), "test key"), errTestWriteFailed)
}

type keyFailingWriter struct{ err error }

func (writer keyFailingWriter) Write([]byte) (int, error) { return 0, writer.err }

func TestConnectionFailureEscapingAndFinalization(t *testing.T) {
	t.Parallel()
	cmd := newConnectCmd(commandio.NewLifecycle())
	require.NoError(t, cmd.Flags().Set("format", "json"))
	failure := &asym.CertificateConnection{Endpoint: "service.test:443", Transport: "quic", Error: "peer: \u009b\u202e"}
	var output bytes.Buffer
	cmd.SetOut(&output)
	require.NoError(t, writeConnectionFailure(cmd, failure))
	assert.Contains(t, output.String(), `\u009b\u202e`)
	var decoded asym.CertificateConnection
	require.NoError(t, json.Unmarshal(output.Bytes(), &decoded))
	assert.Equal(t, *failure, decoded)

	// A partial final block is emitted only when the Base64 encoder closes.
	if output.Len()%3 == 0 {
		failure.Error += "!"
	}
	require.NoError(t, cmd.Flags().Set("encoding", "base64"))
	cmd.SetOut(failPaddingWriter{})
	require.ErrorIs(t, writeConnectionFailure(cmd, failure), errTestWriteFailed)
	cmd.SetOut(keyFailingWriter{})
	require.ErrorIs(t, writeConnectionFailure(cmd, failure), io.ErrShortWrite)
}

type failPaddingWriter struct{}

func (failPaddingWriter) Write(data []byte) (int, error) {
	if bytes.ContainsRune(data, '=') {
		return 0, errTestWriteFailed
	}
	return len(data), nil
}
