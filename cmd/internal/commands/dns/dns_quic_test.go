package dns_test

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"testing"

	"codeberg.org/miekg/dns"
	"github.com/quic-go/quic-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sosheskaz/swys/internal/dnsquery"
)

func TestDoQRejectsMalformedResponse(t *testing.T) {
	t.Parallel()

	identity := newEncryptedDNSTestIdentity(t, []string{"resolver.example"}, nil)
	for name, send := range map[string]func(*quic.Stream, *dns.Msg) error{
		"nonzero ID": func(stream *quic.Stream, reply *dns.Msg) error {
			reply.ID = 1
			return writeDoQReply(stream, reply)
		},
		"TCP keepalive": func(stream *quic.Stream, reply *dns.Msg) error {
			reply.Pseudo = []dns.RR{&dns.TCPKEEPALIVE{}}
			return writeDoQReply(stream, reply)
		},
		"extra response": func(stream *quic.Stream, reply *dns.Msg) error {
			if err := writeDoQReply(stream, reply); err != nil {
				return err
			}
			return writeDoQReply(stream, reply)
		},
		"early FIN": func(stream *quic.Stream, _ *dns.Msg) error {
			if _, err := stream.Write([]byte{0, 2, 0}); err != nil {
				return fmt.Errorf("write truncated DoQ response: %w", err)
			}
			return nil
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			endpoint := startDoQTestServer(t, &identity, false, func(stream *quic.Stream, request *dns.Msg) error {
				return send(stream, standardDNSReply(request))
			})
			stdout, _, err := executeRootStreams(t, "dns", endpoint, "example.test", "--insecure-no-verify")
			require.ErrorIs(t, err, dnsquery.ErrResponseMismatch)
			assert.Empty(t, stdout)
		})
	}
}

func TestDoQCancellationBeforeResponseFIN(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	root := newRootCmd()
	root.SetContext(ctx)
	identity := newEncryptedDNSTestIdentity(t, []string{"resolver.example"}, nil)
	endpoint := startDoQTestServer(t, &identity, false, func(stream *quic.Stream, request *dns.Msg) error {
		if err := writeDoQReply(stream, standardDNSReply(request)); err != nil {
			return err
		}
		cancel()
		<-stream.Context().Done()
		return nil
	})
	stdout, _, err := executeRootCommandStreams(t, root, "dns", endpoint, "example.test", "--insecure")
	require.ErrorIs(t, err, context.Canceled)
	assert.Empty(t, stdout)
}

func startDoQTestServer(t *testing.T, identity *encryptedDNSTestIdentity, requireClient bool, reply func(*quic.Stream, *dns.Msg) error) string {
	t.Helper()
	config := &tls.Config{Certificates: []tls.Certificate{identity.serverCert}, NextProtos: []string{"doq"}, MinVersion: tls.VersionTLS13}
	if requireClient {
		config.ClientAuth = tls.RequireAndVerifyClientCert
		config.ClientCAs = identity.clientRoots
	}
	listener, err := quic.ListenAddr("127.0.0.1:0", config, nil)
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
		assert.Equal(t, "doq", conn.ConnectionState().TLS.NegotiatedProtocol)
		stream, err := conn.AcceptStream(t.Context())
		if !assert.NoError(t, err) {
			return
		}
		// Wait for the client's FIN before replying, and require exactly one frame.
		wire, err := io.ReadAll(io.LimitReader(stream, dns.MaxMsgSize+3))
		if !assert.NoError(t, err) || !assert.Greater(t, len(wire), 2) {
			return
		}
		assert.Equal(t, len(wire)-2, int(binary.BigEndian.Uint16(wire)))
		request, err := unpackDNSFixture(wire[2:])
		if !assert.NoError(t, err) || !assert.Len(t, request.Question, 1) {
			return
		}
		// RFC 8467 excludes the length prefix from the padded message size.
		assert.Equal(t, 128, len(wire)-2)
		if assert.Len(t, request.Pseudo, 1) {
			assert.IsType(t, &dns.PADDING{}, request.Pseudo[0])
		}
		assert.Zero(t, request.ID)
		assert.Equal(t, "example.test.", request.Question[0].Header().Name)
		assert.NoError(t, reply(stream, request))
		if stream.Context().Err() == nil {
			assert.NoError(t, stream.Close())
		}
	}()
	return "@quic://" + listener.Addr().String()
}

func standardDoQReply(stream *quic.Stream, request *dns.Msg) error {
	return writeDoQReply(stream, standardDNSReply(request))
}

func writeDoQReply(stream *quic.Stream, reply *dns.Msg) error {
	wire, err := packDNSFixture(reply)
	if err != nil {
		return fmt.Errorf("pack DoQ response: %w", err)
	}
	frame := binary.BigEndian.AppendUint16(nil, uint16(len(wire)))
	if _, err := stream.Write(append(frame, wire...)); err != nil {
		return fmt.Errorf("write DoQ response: %w", err)
	}
	return nil
}
