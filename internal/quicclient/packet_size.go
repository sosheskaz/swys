package quicclient

import (
	"errors"
	"fmt"
	"strings"

	"github.com/quic-go/quic-go"
)

const (
	// MinInitialPacketSize is the RFC 9000 minimum UDP payload and SwYS default.
	MinInitialPacketSize = 1200
	// MaxInitialPacketSize is quic-go's maximum packet buffer size.
	MaxInitialPacketSize = 1452
)

var errPacketSize = errors.New("invalid initial QUIC UDP payload size")

// ValidateInitialPacketSize rejects values quic-go would silently clamp.
func ValidateInitialPacketSize(size int) error {
	if size < MinInitialPacketSize || size > MaxInitialPacketSize {
		return fmt.Errorf("%w: expected %d to %d bytes", errPacketSize, MinInitialPacketSize, MaxInitialPacketSize)
	}
	return nil
}

// HandshakeError preserves the cause and suggests a smaller starting size
// only when the local socket or a peer reports a message-size failure.
func HandshakeError(err error, size uint16) error {
	peer, ok := errors.AsType[*quic.TransportError](err)
	remote := ok && peer.Remote && peer.ErrorCode == quic.InternalError && strings.Contains(strings.ToLower(peer.ErrorMessage), "message too long")
	if !remote && !errors.Is(err, errMessageTooLong) {
		return fmt.Errorf("QUIC handshake: %w", err)
	}
	const hint = "a QUIC packet may be too large for this network path"
	if size > MinInitialPacketSize {
		return fmt.Errorf("QUIC handshake: %w; %s. Try --quic-initial-packet-size %d", err, hint, MinInitialPacketSize)
	}
	return fmt.Errorf("QUIC handshake: %w; %s. The initial size is already %d bytes. The path may not support QUIC. Try a TCP-based transport",
		err, hint, MinInitialPacketSize)
}
