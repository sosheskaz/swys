package dnsquery

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	externalDNS "codeberg.org/miekg/dns"

	"github.com/sosheskaz/swys/internal/quicclient"
)

// RFC 9250 §4.3.
const (
	doqProtocolError    = 0x2
	doqRequestCancelled = 0x3
)

func exchangeQUIC(ctx context.Context, q *externalDNS.Msg, e Endpoint, c *tls.Config) (_ *externalDNS.Msg, retErr error) {
	frame, err := packDNSFrame(q, "QUIC")
	if err != nil {
		return nil, err
	}
	config, err := tlsConfig(e, c)
	if err != nil {
		return nil, err
	}
	config.MinVersion = tls.VersionTLS13
	config.NextProtos = []string{"doq"}
	conn, closeConn, err := quicclient.Dial(ctx, e.address, config, nil)
	if err != nil {
		return nil, fmt.Errorf("dial DNS-over-QUIC endpoint: %w", err)
	}
	defer func() { retErr = errors.Join(retErr, closeConn()) }()
	stream, err := conn.OpenStreamSync(ctx)
	if err != nil {
		return nil, fmt.Errorf("open DNS-over-QUIC stream: %w", err)
	}
	stop := context.AfterFunc(ctx, func() {
		stream.CancelRead(doqRequestCancelled)
		stream.CancelWrite(doqRequestCancelled)
	})
	defer stop()

	if _, err := stream.Write(frame); err != nil {
		return nil, contextError(ctx, err)
	}
	if err := stream.Close(); err != nil {
		return nil, contextError(ctx, err)
	}
	// All supported questions have a single response. Wait for FIN, with
	// one byte of headroom to detect an oversized or additional frame.
	wire, err := io.ReadAll(io.LimitReader(stream, externalDNS.MaxMsgSize+3))
	if err != nil {
		return nil, contextError(ctx, err)
	}
	response, err := unpackDoQResponse(wire)
	if err != nil {
		return nil, errors.Join(err, conn.CloseWithError(doqProtocolError, "invalid DNS response"))
	}
	return response, nil
}

func unpackDoQResponse(wire []byte) (*externalDNS.Msg, error) {
	if len(wire) < 2 || int(binary.BigEndian.Uint16(wire)) != len(wire)-2 {
		return nil, fmt.Errorf("%w: expected one complete DNS-over-QUIC response", ErrResponseMismatch)
	}
	response := &externalDNS.Msg{Data: wire[2:]}
	if err := response.Unpack(); err != nil {
		return nil, fmt.Errorf("unpack DNS-over-QUIC response: %w", err)
	}
	if response.ID != 0 {
		return nil, fmt.Errorf("%w: nonzero DNS-over-QUIC message ID", ErrResponseMismatch)
	}
	for _, option := range response.Pseudo {
		if _, ok := option.(*externalDNS.TCPKEEPALIVE); ok {
			return nil, fmt.Errorf("%w: TCP keepalive in DNS-over-QUIC response", ErrResponseMismatch)
		}
	}
	return response, nil
}
