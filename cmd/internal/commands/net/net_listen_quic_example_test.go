package net_test

import (
	"bytes"
	"context"
	"io"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sosheskaz/swys/internal/netconn"
)

func TestExampleNetListenQUIC(t *testing.T) {
	t.Parallel()
	identity := createNetworkTestIdentity(t)
	payload := bytes.Repeat([]byte{0, 0xff, 'x', '\n'}, 1<<19)
	for _, test := range []struct {
		name              string
		request, response []byte
		receiveOnly       bool
	}{
		{name: "pipe into a receive-only listener", request: payload, receiveOnly: true},
		{name: "drain a large reply after input EOF", request: bytes.Repeat([]byte("request\n"), 1<<16), response: payload},
		{name: "empty input still opens the stream", response: []byte("ready\n")},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			args := []string{
				"net", "listen", "--quic", "127.0.0.1:0",
				"--cert", identity.serverCert, "--key", identity.serverKey, "--verbose",
			}
			var input io.Reader = bytes.NewReader(test.response)
			unused := &unexpectedListenerInputReader{}
			if test.receiveOnly {
				args = append(args, "--recv-only")
				input = unused
			}
			run := startExampleListenCommand(t, input, args...)
			stop := context.AfterFunc(ctx, run.cancel)
			defer stop()
			address := readExampleListeningAddress(t, run.stderr, "listening quic ")
			diagnostics := drainExampleStderr(run.stderr)

			client := newRootCmd()
			client.SetContext(ctx)
			client.SetIn(bytes.NewReader(test.request))
			response, stderr, err := executeRootCommandStreams(t, client,
				"net", "connect", "--quic", address, "--ca", identity.caCert, "--servername", "localhost")
			require.NoError(t, err, "%s", stderr)
			select {
			case err := <-run.done:
				require.NoError(t, err)
			case <-ctx.Done():
				t.Fatal("listener did not exit after the exchange")
			}
			assertExamplePayload(t, run.stdout.Bytes(), test.request)
			assertExamplePayload(t, []byte(response), test.response)
			if test.receiveOnly {
				assert.Zero(t, unused.reads.Load())
			}
			assert.Contains(t, <-diagnostics, "swys-raw/1")
		})
	}
}

func TestNetListenQUICPeerClose(t *testing.T) {
	t.Parallel()
	identity := createNetworkTestIdentity(t)
	for _, test := range []struct {
		name       string
		disconnect bool
	}{
		{"disconnect while waiting for local input", true},
		{"no close after response", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
			defer cancel()
			reader, writer := io.Pipe()
			defer func() { assert.NoError(t, writer.Close()) }()
			args := []string{"net", "listen", "--quic", "127.0.0.1:0", "--cert", identity.serverCert, "--key", identity.serverKey, "--verbose", "--alpn", "raw-test"}
			if !test.disconnect {
				args = append(args, "--recv-only", "--wait", "500ms")
			}
			run := startExampleListenCommand(t, reader, args...)
			stop := context.AfterFunc(ctx, run.cancel)
			defer stop()
			address := readExampleListeningAddress(t, run.stderr, "listening quic ")
			drainExampleStderr(run.stderr)
			conn, err := quic.DialAddr(ctx, address, tlsClientConfig(t, &identity, nil, []string{"raw-test"}), nil)
			require.NoError(t, err)
			defer func() { assert.NoError(t, conn.CloseWithError(0, "")) }()
			stream, err := conn.OpenStreamSync(ctx)
			require.NoError(t, err)
			_, err = stream.Write([]byte("ready"))
			require.NoError(t, err)
			require.NoError(t, stream.Close())
			run.stdout.waitFor(t, run.done, "ready")
			if test.disconnect {
				require.NoError(t, conn.CloseWithError(0, ""))
			}
			select {
			case err := <-run.done:
				require.Error(t, err)
				if !test.disconnect {
					require.ErrorIs(t, err, netconn.ErrDrainTimeout)
				}
			case <-ctx.Done():
				t.Fatal("listener did not stop")
			}
			require.NoError(t, ctx.Err())
		})
	}
}
