package net_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sosheskaz/swys/cmd/internal/cli/certinput"
	"github.com/sosheskaz/swys/internal/netconn"
)

func TestNetStreamTimeoutAndDrainDefaults(t *testing.T) {
	t.Parallel()
	assert.Equal(t, "0s", newNetListenTestCommand(t, "tcp").Flags().Lookup("connect-timeout").DefValue, "listen timeout default")
	assert.Equal(t, "5s", newNetConnectTestCommand(t).Flags().Lookup("connect-timeout").DefValue, "connect timeout default")
	for _, test := range []struct {
		command *cobra.Command
		name    string
	}{
		{name: "connect TCP", command: newNetConnectTestCommand(t)},
		{name: "listen TCP", command: newNetListenTestCommand(t, "tcp")},
	} {
		assert.Equal(t, "0s", test.command.Flags().Lookup("wait").DefValue, "%s wait default", test.name)
		assert.Equal(t, "true", test.command.Flags().Lookup("close-write").DefValue, "%s close-write default", test.name)
		assert.Equal(t, "true", test.command.Flags().Lookup("duplex").DefValue, "%s duplex default", test.name)
		assert.Empty(t, test.command.Flags().Lookup("duplex").Shorthand, "%s duplex shorthand", test.name)
	}
	flag := newNetListenTestCommand(t, "tcp").Flags().Lookup("recv-only")
	if flag == nil {
		t.Error("listen TCP has no recv-only flag")
	} else if flag.DefValue != "false" || flag.Shorthand != "r" {
		t.Errorf("listen TCP recv-only flag = default:%q shorthand:%q, want false and r", flag.DefValue, flag.Shorthand)
	}
	if connectFlag := newNetConnectTestCommand(t).Flags().Lookup("recv-only"); connectFlag != nil {
		t.Error("connect TCP unexpectedly has recv-only flag")
	}
}

func TestNetListenTCPReceiveOnlyRejectsConflictingInputModesBeforeIO(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		args []string
	}{
		{name: "duplex", args: []string{"--recv-only", "--duplex"}},
		{name: "input", args: []string{"--recv-only", "--input", filepath.Join(t.TempDir(), "missing")}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			args := append([]string{"net", "listen", "127.0.0.1:0"}, test.args...)
			_, _, err := executeRootStreams(t, args...)
			require.ErrorIs(t, err, errInvalidNetworkFlags, "before input setup")
		})
	}
}

func TestNetListenTCPPositiveAcceptTimeout(t *testing.T) {
	t.Parallel()
	_, _, err := executeRootStreams(
		t,
		"net", "listen", "127.0.0.1:0",
		"--connect-timeout", "30ms",
	)
	require.ErrorIs(t, err, context.DeadlineExceeded)
	assert.Contains(t, err.Error(), "accept TCP connection on")
}

func TestNetListenTCPRejectsMissingPort(t *testing.T) {
	t.Parallel()
	for _, address := range []string{"localhost:", ":", "localhost", "http", "65536"} {
		_, _, err := executeRootStreams(t, "net", "listen", address)
		require.ErrorIs(t, err, errInvalidHostPort)
	}
}

func TestNetListenTCPAcceptsColonPortCompatibility(t *testing.T) {
	t.Parallel()
	_, _, err := executeRootStreams(
		t,
		"net", "listen", ":0",
		"--connect-timeout", "30ms",
	)
	require.ErrorIs(t, err, context.DeadlineExceeded)
}

func TestNetListenHelpDocumentsOptionalHost(t *testing.T) {
	t.Parallel()
	stdout, _, err := executeRootStreams(t, "net", "listen", "--help")
	require.NoError(t, err)
	assert.Contains(t, stdout, "net listen [host:]port")
	assert.Contains(t, stdout, "Omit the host")
}

func TestNetConnectStillRejectsMissingHost(t *testing.T) {
	t.Parallel()
	for _, address := range []string{":8080", "8080"} {
		_, _, err := executeRootStreams(t, "net", "connect", address)
		require.ErrorIs(t, err, errInvalidHostPort)
	}
}

func TestNetListenTCPBindFailure(t *testing.T) {
	t.Parallel()
	occupied, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() {
		if err := occupied.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			t.Errorf("close occupied listener: %v", err)
		}
	})
	_, _, err = executeRootStreams(t, "net", "listen", occupied.Addr().String())
	require.ErrorContains(t, err, "listen on TCP endpoint")
}

func TestNetListenTCPRelaysEncodedPayload(t *testing.T) {
	t.Parallel()
	listenerInput := base64.StdEncoding.EncodeToString([]byte("listener payload"))
	run := startExampleListenCommand(
		t,
		strings.NewReader(listenerInput),
		"net", "listen", "127.0.0.1:0",
		"--input-encoding", "base64",
		"--encoding", "base64",
		"--verbose",
		"--wait", "1s",
	)
	address := readExampleListeningAddress(t, run.stderr, "listening tcp ")
	stderr := drainExampleStderr(run.stderr)
	connection := dialListenTestTCP(t, address)
	if _, err := io.WriteString(connection, "client payload"); err != nil {
		t.Fatal(err)
	}
	received := make([]byte, len("listener payload"))
	if _, err := io.ReadFull(connection, received); err != nil {
		t.Fatal(err)
	}
	closeListenTestTCP(t, connection)
	if got := string(received); got != "listener payload" {
		t.Fatalf("client received %q, want decoded listener payload", got)
	}
	require.NoError(t, <-run.done)
	decoded, err := base64.StdEncoding.DecodeString(run.stdout.String())
	require.NoError(t, err)
	if got := string(decoded); got != "client payload" {
		t.Fatalf("decoded listener output = %q, want client payload", got)
	}
	if got := <-stderr; !strings.Contains(got, "accepted tcp ") {
		t.Fatalf("stderr = %q, want accepted diagnostic", got)
	}
}

func TestNetListenTCPTimeoutOnlyCoversSetup(t *testing.T) {
	t.Parallel()
	run := startExampleListenCommand(
		t,
		strings.NewReader("request"),
		"net", "listen", "127.0.0.1:0",
		"--connect-timeout", "1s",
		"--verbose",
		// The peer's close ends the drain; a --wait window would also have to
		// cover the deliberate delay below, which a stalled host can exhaust.
		"--wait", "0",
	)
	address := readExampleListeningAddress(t, run.stderr, "listening tcp ")
	stderr := drainExampleStderr(run.stderr)
	connection := dialListenTestTCP(t, address)
	request := make([]byte, len("request"))
	if _, err := io.ReadFull(connection, request); err != nil {
		t.Fatal(err)
	}
	if string(request) != "request" {
		t.Fatalf("client received %q, want request", request)
	}
	time.Sleep(2 * time.Second)
	if _, err := io.WriteString(connection, "delayed response"); err != nil {
		t.Fatal(err)
	}
	closeListenTestTCP(t, connection)
	require.NoError(t, <-run.done)
	if got := run.stdout.String(); got != "delayed response" {
		t.Fatalf("listener output = %q, want delayed response", got)
	}
	<-stderr
}

func TestNetListenTCPCloseWriteSignalsInputEOF(t *testing.T) {
	t.Parallel()
	run := startExampleListenCommand(
		t,
		strings.NewReader("request"),
		"net", "listen", "127.0.0.1:0",
		"--close-write",
		"--verbose",
		"--wait", "1s",
	)
	address := readExampleListeningAddress(t, run.stderr, "listening tcp ")
	stderr := drainExampleStderr(run.stderr)
	connection := dialListenTestTCP(t, address)
	request, err := io.ReadAll(connection)
	require.NoError(t, err)
	if string(request) != "request" {
		t.Fatalf("client received %q, want request before EOF", request)
	}
	if _, err := io.WriteString(connection, "response"); err != nil {
		t.Fatal(err)
	}
	closeListenTestTCP(t, connection)
	require.NoError(t, <-run.done)
	if got := run.stdout.String(); got != "response" {
		t.Fatalf("listener output = %q, want response", got)
	}
	<-stderr
}

func TestNetListenTCPDrainTimeoutPreservesPartialOutput(t *testing.T) {
	t.Parallel()
	// Input EOF opens the drain window, so input stays open until the partial
	// response is out; otherwise a slow host can close the connection first.
	input, inputWriter := io.Pipe()
	t.Cleanup(func() {
		if err := inputWriter.Close(); err != nil && !errors.Is(err, io.ErrClosedPipe) {
			t.Errorf("close listener input writer: %v", err)
		}
	})
	run := startExampleListenCommand(
		t,
		input,
		"net", "listen", "127.0.0.1:0",
		"--verbose",
		"--wait", "200ms",
	)
	address := readExampleListeningAddress(t, run.stderr, "listening tcp ")
	stderr := drainExampleStderr(run.stderr)
	connection := dialListenTestTCP(t, address)
	t.Cleanup(func() { closeListenTestTCP(t, connection) })
	_, err := io.WriteString(connection, "partial response")
	require.NoError(t, err)
	run.stdout.waitFor(t, run.done, "partial response")
	require.NoError(t, inputWriter.Close())

	select {
	case err := <-run.done:
		require.ErrorIs(t, err, netconn.ErrDrainTimeout)
	case <-time.After(10 * time.Second):
		t.Fatal("listener did not return when its drain timeout expired")
	}
	assert.Equal(t, "partial response", run.stdout.String())
	<-stderr
}

// A receive-only listener starts its drain timer once the stream is ready and
// reads no input that could hold it back, so peer data would race expiry. A
// silent peer makes expiry the only outcome; the test above covers output
// preserved by the same drain.
func TestNetListenTCPReceiveOnlyDrainTimeoutWithSilentPeer(t *testing.T) {
	t.Parallel()
	run := startExampleListenCommand(
		t,
		strings.NewReader(""),
		"net", "listen", "127.0.0.1:0",
		"--verbose",
		"--recv-only",
		"--wait", "200ms",
	)
	address := readExampleListeningAddress(t, run.stderr, "listening tcp ")
	stderr := drainExampleStderr(run.stderr)
	connection := dialListenTestTCP(t, address)
	t.Cleanup(func() { closeListenTestTCP(t, connection) })

	select {
	case err := <-run.done:
		require.ErrorIs(t, err, netconn.ErrDrainTimeout)
	case <-time.After(10 * time.Second):
		t.Fatal("receive-only listener did not return when its drain timeout expired")
	}
	assert.Empty(t, run.stdout.String())
	<-stderr
}

func TestNetListenTCPZeroWaitDrainsUntilPeerCloses(t *testing.T) {
	t.Parallel()
	run := startExampleListenCommand(
		t,
		strings.NewReader(""),
		"net", "listen", "127.0.0.1:0",
		"--verbose",
		"--wait", "0",
	)
	address := readExampleListeningAddress(t, run.stderr, "listening tcp ")
	stderr := drainExampleStderr(run.stderr)
	connection := dialListenTestTCP(t, address)
	time.Sleep(75 * time.Millisecond)
	if _, err := io.WriteString(connection, "late response"); err != nil {
		t.Fatal(err)
	}
	closeListenTestTCP(t, connection)
	require.NoError(t, <-run.done)
	if got := run.stdout.String(); got != "late response" {
		t.Fatalf("listener output = %q, want late response", got)
	}
	<-stderr
}

func TestNetListenTLSVerifiedServerWithoutClientAuthentication(t *testing.T) {
	t.Parallel()
	identity := createNetworkTestIdentity(t)
	run := startExampleListenCommand(
		t,
		strings.NewReader("server payload"),
		"net", "listen", "-T", "127.0.0.1:0",
		"--cert", identity.serverCert,
		"--key", identity.serverKey,
		"--verbose",
		"--wait", "1s",
	)
	address := readExampleListeningAddress(t, run.stderr, "listening tls ")
	stderr := drainExampleStderr(run.stderr)
	connection := dialListenTestTLS(t, address, tlsClientConfig(t, &identity, nil, nil))
	if _, err := io.WriteString(connection, "client payload"); err != nil {
		t.Fatal(err)
	}
	received := make([]byte, len("server payload"))
	if _, err := io.ReadFull(connection, received); err != nil {
		t.Fatal(err)
	}
	closeListenTestTLS(t, connection)
	require.NoError(t, <-run.done)
	if got := run.stdout.String(); got != "client payload" {
		t.Fatalf("listener output = %q, want client payload", got)
	}
	if got := string(received); got != "server payload" {
		t.Fatalf("client received %q, want server payload", got)
	}
	stderrText := <-stderr
	for _, want := range []string{
		"accepted tls ",
		"version                TLS",
		"cipher                 TLS_",
		"alpn                   (none)",
		"sni                    localhost",
		"peer certificates      0",
		"client chain verified  no",
	} {
		assert.Contains(t, stderrText, want)
	}
}

func TestNetListenTLSVerboseEscapesMetadata(t *testing.T) {
	t.Parallel()
	const hostileALPN = "h2\n  sni: attacker.example"
	identity := createNetworkTestIdentity(t)
	run := startExampleListenCommand(
		t,
		strings.NewReader(""),
		"net", "listen", "--tls", "127.0.0.1:0",
		"--cert", identity.serverCert,
		"--key", identity.serverKey,
		"--alpn", hostileALPN,
		"--verbose",
		"--wait", "1s",
	)
	address := readExampleListeningAddress(t, run.stderr, "listening tls ")
	stderr := drainExampleStderr(run.stderr)
	config := tlsClientConfig(t, &identity, nil, []string{hostileALPN})
	config.ServerName = "peer.example\nFORGED-DIAGNOSTIC\x1b[2J"
	// The hostile SNI intentionally cannot match the test server certificate.
	config.InsecureSkipVerify = true
	connection := dialListenTestTLS(t, address, config)
	closeListenTestTLS(t, connection)
	require.NoError(t, <-run.done)
	stderrText := <-stderr
	if strings.Contains(stderrText, "\nFORGED-DIAGNOSTIC") || strings.Contains(stderrText, "\x1b") {
		t.Fatalf("stderr contains peer-controlled terminal controls: %q", stderrText)
	}
	if want := `sni                    peer.example\nFORGED-DIAGNOSTIC\x1b[2J`; !strings.Contains(stderrText, want) {
		t.Fatalf("stderr = %q, want escaped SNI %q", stderrText, want)
	}
	assert.NotContains(t, stderrText, "\n  sni: attacker.example")
	if want := `alpn                   h2\n  sni: attacker.example`; !strings.Contains(stderrText, want) {
		t.Fatalf("stderr = %q, want escaped ALPN %q", stderrText, want)
	}
}

func TestNetListenTLSRequiresAndValidatesServerIdentityBeforeBind(t *testing.T) {
	t.Parallel()
	identity := createNetworkTestIdentity(t)
	_, _, err := executeRootStreams(t, "net", "listen", "--tls", "127.0.0.1:0")
	if err == nil || !strings.Contains(err.Error(), "required flag") {
		t.Fatalf("missing identity error = %v, want required flags", err)
	}
	_, _, err = executeRootStreams(
		t,
		"net", "listen", "--tls", "127.0.0.1:0",
		"--cert", identity.serverCert,
		"--key", identity.clientKey,
	)
	require.ErrorIs(t, err, errTLSServerKeyMismatch)
}

func TestNetListenTLSRejectsUnusableServerIdentityBeforeBind(t *testing.T) {
	t.Parallel()
	identity := createNetworkTestIdentity(t)
	now := time.Now()
	expiredCert, expiredKey := writeListenTestSelfSignedIdentity(
		t,
		now.Add(-2*time.Hour),
		now.Add(-time.Hour),
		[]x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	)
	futureCert, futureKey := writeListenTestSelfSignedIdentity(
		t,
		now.Add(time.Hour),
		now.Add(2*time.Hour),
		[]x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	)
	brokenCert, brokenKey := writeListenTestBrokenChain(t)
	outOfOrderCert, outOfOrderKey := writeListenTestOutOfOrderChain(t)

	occupied, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() {
		if err := occupied.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			t.Errorf("close occupied listener: %v", err)
		}
	})
	tests := []struct {
		name string
		cert string
		key  string
	}{
		{name: "expired", cert: expiredCert, key: expiredKey},
		{name: "not yet valid", cert: futureCert, key: futureKey},
		{name: "client-only usage", cert: identity.clientCert, key: identity.clientKey},
		{name: "unrelated issuer", cert: brokenCert, key: brokenKey},
		{name: "out-of-order extra certificate", cert: outOfOrderCert, key: outOfOrderKey},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			_, _, err := executeRootStreams(
				t,
				"net", "listen", "--tls", occupied.Addr().String(),
				"--cert", test.cert,
				"--key", test.key,
			)
			if err == nil || !strings.Contains(err.Error(), "validate --cert server certificate chain") {
				t.Fatalf("error = %v, want server identity validation failure", err)
			}
			assert.NotContains(t, err.Error(), "listen on TCP endpoint")
		})
	}
}

func TestNetListenTLSRejectsMalformedCABeforeBind(t *testing.T) {
	t.Parallel()
	identity := createNetworkTestIdentity(t)
	caPath := filepath.Join(t.TempDir(), "malformed-ca.pem")
	require.NoError(t, os.WriteFile(caPath, []byte("not a PEM certificate"), 0o600))
	occupied, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() {
		if err := occupied.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			t.Errorf("close occupied listener: %v", err)
		}
	})
	_, _, err = executeRootStreams(
		t,
		"net", "listen", "--tls", occupied.Addr().String(),
		"--cert", identity.serverCert,
		"--key", identity.serverKey,
		"--ca", caPath,
	)
	require.ErrorIs(t, err, errTrailingCertificateData)
}

func TestNetListenTLSRejectsMissingAndUntrustedClientsWithoutPayload(t *testing.T) {
	t.Parallel()
	serverIdentity := createNetworkTestIdentity(t)
	untrustedIdentity := createNetworkTestIdentity(t)
	untrustedClient, err := tls.LoadX509KeyPair(untrustedIdentity.clientCert, untrustedIdentity.clientKey)
	require.NoError(t, err)
	tests := []struct {
		identity *tls.Certificate
		name     string
	}{
		{name: "missing client certificate"},
		{name: "untrusted client certificate", identity: &untrustedClient},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			run := startExampleListenCommand(
				t,
				strings.NewReader("must not be sent"),
				"net", "listen", "--tls", "127.0.0.1:0",
				"--cert", serverIdentity.serverCert,
				"--key", serverIdentity.serverKey,
				"--ca", serverIdentity.caCert,
				"--connect-timeout", "1s",
				"--verbose",
			)
			address := readExampleListeningAddress(t, run.stderr, "listening tls ")
			stderr := drainExampleStderr(run.stderr)
			config := tlsClientConfig(t, &serverIdentity, test.identity, nil)
			connection, dialErr := (&tls.Dialer{
				NetDialer: &net.Dialer{Timeout: time.Second},
				Config:    config,
			}).DialContext(t.Context(), "tcp", address)
			if dialErr == nil {
				if err := connection.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
					t.Fatal(err)
				}
				buffer := make([]byte, 1)
				n, readErr := connection.Read(buffer)
				closeListenTestTCP(t, connection)
				if n != 0 || readErr == nil {
					t.Fatalf("unauthenticated client received %q with error %v", buffer[:n], readErr)
				}
			}
			if err := <-run.done; err == nil || !strings.Contains(err.Error(), "handshake with accepted TLS connection") {
				t.Fatalf("listener error = %v, want failed authenticated handshake", err)
			}
			if got := run.stdout.String(); got != "" {
				t.Fatalf("listener output = %q, want no unauthenticated payload", got)
			}
			<-stderr
		})
	}
}

func TestNetListenTLSHandshakeTimeoutClosesConnection(t *testing.T) {
	t.Parallel()
	identity := createNetworkTestIdentity(t)
	run := startExampleListenCommand(
		t,
		strings.NewReader("must not be sent"),
		"net", "listen", "--tls", "127.0.0.1:0",
		"--cert", identity.serverCert,
		"--key", identity.serverKey,
		// Long enough for a loaded runner to accept the dial below before the
		// budget expires in the handshake.
		"--connect-timeout", "500ms",
		"--verbose",
	)
	address := readExampleListeningAddress(t, run.stderr, "listening tls ")
	stderr := drainExampleStderr(run.stderr)
	connection := dialListenTestTCP(t, address)
	if err := <-run.done; !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("error = %v, want TLS handshake deadline", err)
	}
	if got := run.stdout.String(); got != "" {
		t.Fatalf("listener output = %q, want no pre-handshake payload", got)
	}
	require.NoError(t, connection.SetReadDeadline(time.Now().Add(time.Second)))
	buffer := make([]byte, 1)
	if n, err := connection.Read(buffer); n != 0 || err == nil {
		t.Fatalf("stalled client read = (%d, %v), want closed connection", n, err)
	}
	closeListenTestTCP(t, connection)
	<-stderr
}

func TestNetListenTLSFlagValidation(t *testing.T) {
	t.Parallel()
	identity := createNetworkTestIdentity(t)
	base := []string{
		"net", "listen", "--tls", "127.0.0.1:0",
		"--cert", identity.serverCert,
		"--key", identity.serverKey,
	}
	tests := []struct {
		name string
		args []string
	}{
		{name: "system CA without bundle", args: []string{"--system-ca"}},
		{name: "ALPN with whitespace", args: []string{"--alpn", "h2, http/1.1"}},
		{name: "negative timeout", args: []string{"--connect-timeout", "-1s"}},
		{name: "negative wait", args: []string{"--wait", "-1s"}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			args := append(slices.Clone(base), test.args...)
			if _, _, err := executeRootStreams(t, args...); !errors.Is(err, errInvalidNetworkFlags) {
				t.Fatalf("error = %v, want errInvalidNetworkFlags", err)
			}
		})
	}
	for _, flag := range []string{"--insecure", "--insecure-no-verify", "--servername"} {
		args := append(slices.Clone(base), flag)
		if _, _, err := executeRootStreams(t, args...); err == nil || !strings.Contains(err.Error(), "unknown flag") {
			t.Fatalf("%s error = %v, want unsupported flag", flag, err)
		}
	}
}

func tlsClientConfig(
	t *testing.T,
	identity *networkTestIdentity,
	clientIdentity *tls.Certificate,
	nextProtocols []string,
) *tls.Config {
	t.Helper()
	caPEM, err := os.ReadFile(identity.caCert)
	require.NoError(t, err)
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(caPEM) {
		t.Fatal("append listener test CA")
	}
	config := &tls.Config{RootCAs: roots, ServerName: "localhost", NextProtos: nextProtocols}
	if clientIdentity != nil {
		config.Certificates = []tls.Certificate{*clientIdentity}
	}
	return config
}

func dialListenTestTLS(t *testing.T, address string, config *tls.Config) *tls.Conn {
	t.Helper()
	connection, err := (&tls.Dialer{
		NetDialer: &net.Dialer{Timeout: time.Second},
		Config:    config,
	}).DialContext(t.Context(), "tcp", address)
	require.NoError(t, err)
	tlsConnection, ok := connection.(*tls.Conn)
	if !ok {
		closeListenTestTCP(t, connection)
		t.Fatalf("connection type = %T, want *tls.Conn", connection)
	}
	return tlsConnection
}

func dialListenTestTCP(t *testing.T, address string) *net.TCPConn {
	t.Helper()
	connection, err := (&net.Dialer{Timeout: time.Second}).DialContext(t.Context(), "tcp", address)
	require.NoError(t, err)
	tcpConnection, ok := connection.(*net.TCPConn)
	if !ok {
		closeListenTestTCP(t, connection)
		t.Fatalf("connection type = %T, want *net.TCPConn", connection)
	}
	return tcpConnection
}

func closeListenTestTCP(t *testing.T, connection net.Conn) {
	t.Helper()
	if err := connection.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
		t.Fatal(err)
	}
}

// closeListenTestTLS ends a client session the way the listener expects. Closing
// with the listener's close notice still unread makes the socket reset the
// connection, and Windows then discards the client's own close notice before the
// listener reads it, failing the listener's receive.
func closeListenTestTLS(t *testing.T, connection *tls.Conn) {
	t.Helper()
	defer func() { _ = connection.Close() }() //nolint:errcheck // a failed drain still releases the socket
	require.NoError(t, connection.SetDeadline(time.Now().Add(10*time.Second)))
	require.NoError(t, connection.CloseWrite())
	_, err := io.Copy(io.Discard, connection)
	require.NoError(t, err)
	closeListenTestTCP(t, connection)
}

func writeListenTestSelfSignedIdentity(
	t *testing.T,
	notBefore time.Time,
	notAfter time.Time,
	extKeyUsage []x509.ExtKeyUsage,
) (string, string) {
	t.Helper()
	identity := newTLSCertificateChain(t)
	key, ok := identity.PrivateKey.(*ecdsa.PrivateKey)
	if !ok {
		t.Fatalf("private key type = %T, want *ecdsa.PrivateKey", identity.PrivateKey)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "listener-test"},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           extKeyUsage,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)
	return writeListenTestIdentityFiles(t, [][]byte{der}, key)
}

func writeListenTestBrokenChain(t *testing.T) (string, string) {
	t.Helper()
	identity := newTLSCertificateChain(t)
	unrelated := newTLSCertificateChain(t)
	return writeListenTestIdentityFiles(
		t,
		[][]byte{identity.Certificate[0], unrelated.Certificate[1]},
		identity.PrivateKey,
	)
}

func writeListenTestOutOfOrderChain(t *testing.T) (string, string) {
	t.Helper()
	certificates, leafKey := newListenTestIntermediateChain(t)
	unrelated := newTLSCertificateChain(t)
	return writeListenTestIdentityFiles(
		t,
		[][]byte{certificates[0], unrelated.Certificate[1], certificates[1], certificates[2]},
		leafKey,
	)
}

func newListenTestIntermediateChain(t *testing.T) ([][]byte, ed25519.PrivateKey) {
	t.Helper()
	now := time.Now()
	rootPublic, rootKey, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	rootTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "ordered root"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTemplate, rootTemplate, rootPublic, rootKey)
	require.NoError(t, err)
	root, err := x509.ParseCertificate(rootDER)
	require.NoError(t, err)

	intermediatePublic, intermediateKey, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	intermediateTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "ordered intermediate"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	intermediateDER, err := x509.CreateCertificate(
		rand.Reader,
		intermediateTemplate,
		root,
		intermediatePublic,
		rootKey,
	)
	require.NoError(t, err)
	intermediate, err := x509.ParseCertificate(intermediateDER)
	require.NoError(t, err)

	leafPublic, leafKey, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	leafTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(3),
		Subject:      pkix.Name{CommonName: "ordered leaf"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(
		rand.Reader,
		leafTemplate,
		intermediate,
		leafPublic,
		intermediateKey,
	)
	require.NoError(t, err)
	return [][]byte{leafDER, intermediateDER, rootDER}, leafKey
}

func writeListenTestIdentityFiles(t *testing.T, certificates [][]byte, privateKey any) (string, string) {
	t.Helper()
	directory := t.TempDir()
	certPath := filepath.Join(directory, "server.crt")
	keyPath := filepath.Join(directory, "server.key")
	var certPEM []byte
	for _, certificate := range certificates {
		certPEM = append(certPEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate})...)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(privateKey)
	require.NoError(t, err)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	require.NoError(t, os.WriteFile(certPath, certPEM, 0o600))
	require.NoError(t, os.WriteFile(keyPath, keyPEM, 0o600))
	return certPath, keyPath
}

func TestNetListenTLSCredentialFailurePreservesOutputAndInput(t *testing.T) {
	t.Parallel()
	identity := createNetworkTestIdentity(t)
	dir := t.TempDir()
	certPath := filepath.Join(dir, "empty.pem")
	output := filepath.Join(dir, "request")
	require.NoError(t, os.WriteFile(certPath, nil, 0o600))
	require.NoError(t, os.WriteFile(output, []byte("sentinel"), 0o600))
	payload := strings.NewReader("payload")
	root := newRootCmd()
	root.SetIn(payload)
	_, _, err := executeRootCommandStreams(t, root, "net", "listen", "--tls", "127.0.0.1:0", "--cert", certPath, "--key", identity.serverKey, "--output", output)
	require.ErrorIs(t, err, certinput.ErrNoCertificates)
	remaining, err := os.ReadFile(output)
	require.NoError(t, err)
	assert.Equal(t, "sentinel", string(remaining))
	assert.Equal(t, len("payload"), payload.Len())
}

func TestNetListenTLSReceiveOnlyAllowsCredentialStdin(t *testing.T) {
	t.Parallel()
	identity := createNetworkTestIdentity(t)
	key, err := os.ReadFile(identity.serverKey)
	require.NoError(t, err)
	run := startExampleListenCommand(t, strings.NewReader(base64.StdEncoding.EncodeToString(key)),
		"net", "listen", "--tls", "127.0.0.1:0", "--recv-only", "--verbose", "--connect-timeout", "2s",
		"--cert", identity.serverCert, "--key", "-", "--key-encoding", "base64")
	finished, stderrRead := false, false
	var stderr <-chan string
	t.Cleanup(func() {
		run.cancel()
		if stderr == nil {
			stderr = drainExampleStderr(run.stderr)
		}
		if !finished {
			select {
			case <-run.done: //nolint:errcheck // cancellation during failure cleanup may return an error
			case <-time.After(3 * time.Second):
				t.Error("listener command did not exit")
			}
		}
		if !stderrRead {
			select {
			case <-stderr:
			case <-time.After(3 * time.Second):
				t.Error("listener diagnostics did not close")
			}
		}
	})
	address := readExampleListeningAddress(t, run.stderr, "listening tls ")
	stderr = drainExampleStderr(run.stderr)
	connection := dialListenTestTLS(t, address, tlsClientConfig(t, &identity, nil, nil))
	exchangeExampleReceiveOnlyRequest(t, connection, []byte("credential stdin is not payload"))
	select {
	case err := <-run.done:
		finished = true
		require.NoError(t, err)
	case <-time.After(3 * time.Second):
		t.Fatal("receive-only listener did not finish")
	}
	assert.Equal(t, "credential stdin is not payload", run.stdout.String())
	select {
	case text := <-stderr:
		stderrRead = true
		assert.NotContains(t, text, "error")
	case <-time.After(3 * time.Second):
		t.Fatal("listener diagnostics did not finish")
	}
}
