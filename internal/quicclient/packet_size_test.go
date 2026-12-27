package quicclient

import (
	"context"
	"fmt"
	"testing"

	"github.com/quic-go/quic-go"
	"github.com/stretchr/testify/require"
)

func TestHandshakePacketSizeHint(t *testing.T) {
	t.Parallel()
	for _, cause := range []error{
		fmt.Errorf("write udp: %w", errMessageTooLong),
		&quic.TransportError{Remote: true, ErrorCode: quic.InternalError, ErrorMessage: "MESSAGE TOO LONG"},
		fmt.Errorf("dial: %w", &quic.TransportError{Remote: true, ErrorCode: quic.InternalError, ErrorMessage: "27:Write failed with error: 90 (Message too long)"}),
	} {
		minimum := HandshakeError(cause, 1200)
		require.ErrorIs(t, minimum, cause)
		require.ErrorContains(t, minimum, cause.Error())
		require.ErrorContains(t, minimum, "TCP")
		require.NotContains(t, minimum.Error(), "--quic-initial-packet-size")
		larger := HandshakeError(cause, 1280)
		require.ErrorIs(t, larger, cause)
		require.ErrorContains(t, larger, cause.Error())
		require.ErrorContains(t, larger, "may be too large")
		require.ErrorContains(t, larger, "--quic-initial-packet-size 1200")
	}
	for _, cause := range []error{
		context.DeadlineExceeded,
		&quic.TransportError{Remote: true, ErrorCode: quic.InternalError, ErrorMessage: "other failure"},
		&quic.TransportError{ErrorCode: quic.InternalError, ErrorMessage: "message too long"},
		&quic.ApplicationError{Remote: true, ErrorMessage: "message too long"},
	} {
		failure := HandshakeError(cause, 1280)
		require.ErrorIs(t, failure, cause)
		require.EqualError(t, failure, "QUIC handshake: "+cause.Error())
	}
}
