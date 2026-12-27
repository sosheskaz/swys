package net_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sosheskaz/swys/cmd"
	"github.com/sosheskaz/swys/cmd/internal/testcmd"
	"github.com/sosheskaz/swys/internal/netconn"
)

func TestExampleNetConnectQUIC(t *testing.T) {
	t.Parallel()
	identity := testcmd.CreateNetworkIdentityFor(t, cmd.NewCommandWithoutConfig, "echo.test")
	cert, err := tls.LoadX509KeyPair(identity.ServerCert, identity.ServerKey)
	require.NoError(t, err)
	address := startQUICExchange(t, &cert, func(stream *quic.Stream) error {
		// Only respond after the client has finished sending.
		request, err := io.ReadAll(stream)
		if err != nil {
			return fmt.Errorf("read request: %w", err)
		}
		if _, err = stream.Write(request); err != nil {
			return fmt.Errorf("echo request: %w", err)
		}
		return stream.Close()
	})
	endpoint := endpointWithHost(t, address, "echo.test")
	// Exercise flow control in both directions.
	payload := bytes.Repeat([]byte{0, 0xff, '\n', 'a'}, 1<<18)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	root := newRootCmd()
	root.SetContext(ctx)
	root.SetIn(bytes.NewReader(payload))

	stdout, stderr, err := executeRootCommandStreams(t, root,
		"net", "connect", "--quic", endpoint, "--alpn", "echo-test",
		"--resolve", endpoint+":127.0.0.1", "--ca", identity.CACert, "--verbose")
	require.NoError(t, err)
	assert.True(t, bytes.Equal([]byte(stdout), payload), "echo mismatch after receiving %d bytes", len(stdout))
	assert.Contains(t, stderr, "connected quic")
	assert.Contains(t, stderr, "echo-test")
}

func TestNetConnectQUICIgnoresSavedTLSALPN(t *testing.T) {
	t.Parallel()
	cert := newTLSCertificateChain(t)
	address := startQUICExchangeForALPN(t, &cert, nil, "swys-raw/1", func(stream *quic.Stream) error {
		request, err := io.ReadAll(stream)
		if err != nil {
			return fmt.Errorf("read request: %w", err)
		}
		if _, err = stream.Write(request); err != nil {
			return fmt.Errorf("echo request: %w", err)
		}
		return stream.Close()
	})
	// The saved ALPN is a TLS setting; QUIC keeps its own default.
	path := filepath.Join(t.TempDir(), "config.toml")
	require.NoError(t, os.WriteFile(path, []byte("[net.connect]\nalpn = 'h2'\n"), 0o600))
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	root := newRootCmd()
	root.SetContext(ctx)
	root.SetIn(strings.NewReader("request"))

	stdout, _, err := executeRootCommandStreams(t, root,
		"--config", path, "net", "connect", "--quic", address, "--insecure")
	require.NoError(t, err)
	assert.Equal(t, "request", stdout)
}

func TestNetConnectQUICDrainTimeout(t *testing.T) {
	t.Parallel()
	cert := newTLSCertificateChain(t)
	address := startQUICExchange(t, &cert, func(stream *quic.Stream) error {
		_, err := io.Copy(io.Discard, stream)
		if err != nil {
			return fmt.Errorf("read request: %w", err)
		}
		// Leave the response open until the client times out.
		<-stream.Context().Done()
		return nil
	})
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	root := newRootCmd()
	root.SetContext(ctx)
	root.SetIn(strings.NewReader("request"))

	_, _, err := executeRootCommandStreams(t, root,
		"net", "connect", "--quic", address, "--alpn", "echo-test", "--insecure", "--wait", "300ms")
	require.ErrorIs(t, err, netconn.ErrDrainTimeout)
}

func TestNetConnectQUICPrematurePeerEOF(t *testing.T) {
	t.Parallel()
	cert := newTLSCertificateChain(t)
	address := startQUICExchange(t, &cert, func(stream *quic.Stream) error {
		return stream.Close()
	})
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	reader, writer := io.Pipe()
	defer func() { assert.NoError(t, writer.Close()) }()
	root := newRootCmd()
	root.SetContext(ctx)
	root.SetIn(io.MultiReader(strings.NewReader("prefix"), reader))

	_, _, err := executeRootCommandStreams(t, root,
		"net", "connect", "--quic", address, "--alpn", "echo-test", "--insecure")
	require.ErrorContains(t, err, "QUIC peer finished before input EOF")
	assert.NoError(t, ctx.Err(), "peer EOF should interrupt an unfinished upload")
}

func TestNetConnectQUICPeerFINAfterInputEOF(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	cert := newTLSCertificateChain(t)
	input := bytes.Repeat([]byte("request!"), 2048)
	// The last read returns data and EOF together. Keep the final write
	// flow-controlled while the peer ends its response without reading.
	address := startQUICExchangeWithConfig(t, &cert, &quic.Config{InitialStreamReceiveWindow: 1024}, func(stream *quic.Stream) error {
		if err := stream.Close(); err != nil {
			return fmt.Errorf("finish response: %w", err)
		}
		<-ctx.Done()
		return nil
	})
	root := newRootCmd()
	root.SetContext(ctx)
	root.SetIn(finalQUICInput(input))
	_, _, err := executeRootCommandStreams(t, root,
		"net", "connect", "--quic", address, "--alpn", "echo-test", "--insecure")
	require.ErrorContains(t, err, "QUIC peer finished before request FIN")
	assert.NoError(t, ctx.Err(), "peer EOF should interrupt a blocked final write")
}

type finalQUICInput []byte

func (in finalQUICInput) Read(buf []byte) (int, error) {
	if len(buf) < len(in) {
		return 0, io.ErrShortBuffer
	}
	return copy(buf, in), io.EOF
}

func startQUICExchange(t *testing.T, cert *tls.Certificate, handle func(*quic.Stream) error) string {
	t.Helper()
	return startQUICExchangeWithConfig(t, cert, nil, handle)
}

func startQUICExchangeWithConfig(t *testing.T, cert *tls.Certificate, config *quic.Config, handle func(*quic.Stream) error) string {
	t.Helper()
	return startQUICExchangeForALPN(t, cert, config, "echo-test", handle)
}

func startQUICExchangeForALPN(t *testing.T, cert *tls.Certificate, config *quic.Config, alpn string, handle func(*quic.Stream) error) string {
	t.Helper()
	listener, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{*cert},
		MinVersion:   tls.VersionTLS13,
		NextProtos:   []string{alpn},
	}, config)
	require.NoError(t, err)
	done := make(chan struct{})
	t.Cleanup(func() {
		assert.NoError(t, listener.Close())
		<-done
	})
	go func() {
		defer close(done)
		conn, err := listener.Accept(t.Context())
		if !assert.NoError(t, err) {
			return
		}
		t.Cleanup(func() { assert.NoError(t, conn.CloseWithError(0, "")) })
		stream, err := conn.AcceptStream(t.Context())
		if assert.NoError(t, err) {
			assert.NoError(t, handle(stream))
		}
	}()
	return listener.Addr().String()
}
