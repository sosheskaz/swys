package dns_test

import (
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"testing"

	"codeberg.org/miekg/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/dns/dnsmessage"
)

var errOracleQuestion = errors.New("oracle: unexpected question")

// The codeberg.org/miekg/dns Msg.Data layout has changed between v0.x releases.
// These servers encode and decode with golang.org/x/net/dns/dnsmessage instead,
// so a layout change cannot cancel out between our client and a fixture built
// from the same library. Each transport must carry exactly one RFC 1035 message:
// bare for UDP and DoH, behind one two-octet length for TCP and DoT.
func TestDNSTransportsUseStandardWireFormat(t *testing.T) {
	t.Parallel()

	identity := newEncryptedDNSTestIdentity(t, []string{"localhost"}, nil)
	for _, test := range []struct {
		name  string
		start func(*testing.T) (endpoint string, done <-chan error)
		args  []string
	}{
		{name: "UDP", start: startOracleUDPServer},
		{name: "TCP", start: startOracleTCPServer},
		{
			name: "DoT",
			start: func(t *testing.T) (string, <-chan error) {
				t.Helper()
				return startOracleDoTServer(t, identity)
			},
			args: []string{"--ca", identity.caCertPath},
		},
		{
			name: "DoH",
			start: func(t *testing.T) (string, <-chan error) {
				t.Helper()
				return startOracleDoHServer(t, identity)
			},
			args: []string{"--ca", identity.caCertPath},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			endpoint, done := test.start(t)
			args := append([]string{"dns", endpoint, "wire.example", "--select", "values", "--timeout", "5s"}, test.args...)
			stdout, _, err := executeRootStreams(t, args...)
			if err != nil {
				// Prefer the server's diagnosis, but a client that never reached
				// the server leaves nothing to wait for.
				select {
				case serverErr := <-done:
					require.NoError(t, serverErr, "server-side wire check")
				default:
				}
				require.NoError(t, err)
			}
			require.NoError(t, <-done, "server-side wire check")
			assert.Equal(t, "192.0.2.53\n", stdout)
		})
	}
}

// packDNSFixture returns the bare RFC 1035 message for m. Since v0.6.154 the
// library keeps a two-octet length in front of the message in Msg.Data; fixtures
// that write to a transport must not send it.
func packDNSFixture(m *dns.Msg) ([]byte, error) {
	if err := m.Pack(); err != nil {
		return nil, fmt.Errorf("pack DNS fixture: %w", err)
	}
	return append([]byte(nil), m.Data[dns.MsgPrefixSize:]...), nil
}

// unpackDNSFixture decodes a bare RFC 1035 message read from a transport.
func unpackDNSFixture(wire []byte) (*dns.Msg, error) {
	data := binary.BigEndian.AppendUint16(make([]byte, 0, dns.MsgPrefixSize+len(wire)), uint16(len(wire)))
	m := &dns.Msg{Data: append(data, wire...)}
	if err := m.Unpack(); err != nil {
		return nil, fmt.Errorf("unpack DNS fixture: %w", err)
	}
	return m, nil
}

// oracleAnswer parses a bare DNS query independently of the client library and
// returns a bare answer for it.
func oracleAnswer(query []byte) ([]byte, error) {
	var parser dnsmessage.Parser
	header, err := parser.Start(query)
	if err != nil {
		return nil, fmt.Errorf("oracle: parse header: %w", err)
	}
	questions, err := parser.AllQuestions()
	if err != nil {
		return nil, fmt.Errorf("oracle: parse questions: %w", err)
	}
	if len(questions) != 1 || questions[0].Name.String() != "wire.example." || questions[0].Type != dnsmessage.TypeA {
		return nil, fmt.Errorf("%w: %v", errOracleQuestion, questions)
	}
	// A misframed message is shifted by two octets, which corrupts the header and
	// question parsed above.
	builder := dnsmessage.NewBuilder(nil, dnsmessage.Header{
		ID: header.ID, Response: true, RecursionDesired: header.RecursionDesired, RecursionAvailable: true,
	})
	builder.EnableCompression()
	err = errors.Join(
		builder.StartQuestions(),
		builder.Question(questions[0]),
		builder.StartAnswers(),
		builder.AResource(
			dnsmessage.ResourceHeader{Name: questions[0].Name, Class: dnsmessage.ClassINET, TTL: 30},
			dnsmessage.AResource{A: [4]byte{192, 0, 2, 53}},
		),
	)
	answer, finishErr := builder.Finish()
	if err = errors.Join(err, finishErr); err != nil {
		return nil, fmt.Errorf("oracle: build answer: %w", err)
	}
	return answer, nil
}

func startOracleUDPServer(t *testing.T) (string, <-chan error) {
	t.Helper()
	connection, err := (&net.ListenConfig{}).ListenPacket(t.Context(), "udp4", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = connection.Close() }) //nolint:errcheck // test cleanup is best effort
	done := make(chan error, 1)
	go func() {
		buffer := make([]byte, dns.MaxMsgSize)
		length, peer, err := connection.ReadFrom(buffer)
		if err != nil {
			done <- err
			return
		}
		answer, err := oracleAnswer(buffer[:length])
		if err == nil {
			_, err = connection.WriteTo(answer, peer)
		}
		done <- err
	}()
	return "@udp://" + connection.LocalAddr().String(), done
}

func startOracleTCPServer(t *testing.T) (string, <-chan error) {
	t.Helper()
	listener, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() }) //nolint:errcheck // test cleanup is best effort
	done := make(chan error, 1)
	go func() {
		connection, err := listener.Accept()
		if err != nil {
			done <- err
			return
		}
		done <- errors.Join(serveOracleStream(connection), connection.Close())
	}()
	return "@tcp://" + listener.Addr().String(), done
}

//nolint:gocritic // Identity is immutable fixture state.
func startOracleDoTServer(t *testing.T, identity encryptedDNSTestIdentity) (string, <-chan error) {
	t.Helper()
	baseListener, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)
	listener := tls.NewListener(baseListener, &tls.Config{
		Certificates: []tls.Certificate{identity.serverCert}, MinVersion: tls.VersionTLS12,
	})
	t.Cleanup(func() { _ = listener.Close() }) //nolint:errcheck // test cleanup is best effort
	done := make(chan error, 1)
	go func() {
		connection, err := listener.Accept()
		if err != nil {
			done <- err
			return
		}
		done <- errors.Join(serveOracleStream(connection), connection.Close())
	}()
	_, port, err := net.SplitHostPort(listener.Addr().String())
	require.NoError(t, err)
	return "@tls://localhost:" + port, done
}

//nolint:gocritic // Identity is immutable fixture state.
func startOracleDoHServer(t *testing.T, identity encryptedDNSTestIdentity) (string, <-chan error) {
	t.Helper()
	done := make(chan error, 1)
	server := startDoHTestServer(t, identity, false, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		answer, err := func() ([]byte, error) {
			query, err := io.ReadAll(io.LimitReader(request.Body, dns.MaxMsgSize+1))
			if err != nil {
				return nil, fmt.Errorf("read DoH query: %w", err)
			}
			return oracleAnswer(query)
		}()
		done <- err
		if err != nil {
			http.Error(writer, err.Error(), http.StatusBadRequest)
			return
		}
		writer.Header().Set("Content-Type", "application/dns-message")
		_, _ = writer.Write(answer) //nolint:errcheck // the client validates the resulting response
	}))
	return server.endpoint("localhost", "/dns-query"), done
}

// serveOracleStream answers one RFC 1035 §4.2.2 length-framed query.
func serveOracleStream(connection net.Conn) error {
	var length [2]byte
	if _, err := io.ReadFull(connection, length[:]); err != nil {
		return fmt.Errorf("read stream length: %w", err)
	}
	query := make([]byte, binary.BigEndian.Uint16(length[:]))
	if _, err := io.ReadFull(connection, query); err != nil {
		return fmt.Errorf("read stream query: %w", err)
	}
	answer, err := oracleAnswer(query)
	if err != nil {
		return err
	}
	framed := binary.BigEndian.AppendUint16(nil, uint16(len(answer)))
	if _, err := connection.Write(append(framed, answer...)); err != nil {
		return fmt.Errorf("write stream answer: %w", err)
	}
	return nil
}
