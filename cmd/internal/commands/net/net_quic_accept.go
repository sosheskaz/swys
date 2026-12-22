package net

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"github.com/quic-go/quic-go"
	"github.com/spf13/cobra"

	"github.com/sosheskaz/swys/cmd/internal/cli/presentation"
)

// Accept only returns successful handshakes. The transport provides the TLS
// failure via the canceled connection context, even for rejected clients.
func quicHandshakeFailures(transport *quic.Transport) <-chan string {
	failures := make(chan string, 8)
	transport.ConnContext = func(ctx context.Context, client *quic.ClientInfo) (context.Context, error) {
		context.AfterFunc(ctx, func() {
			var failure *quic.TransportError
			if errors.As(context.Cause(ctx), &failure) && failure.ErrorCode.IsCryptoError() {
				// Keep diagnostics bounded under repeated failures. Only the command
				// goroutine writes stderr, and only while it is still accepting.
				select {
				case failures <- fmt.Sprintf("QUIC handshake failed from %s: %s", client.RemoteAddr, escapeNetworkDiagnosticValue(failure.Error())):
				default:
				}
			}
		})
		return ctx, nil
	}
	return failures
}

func acceptQUICExchange(ctx context.Context, cmd *cobra.Command, listener *quic.Listener, failures <-chan string) (*quicExchange, error) {
	ctx, cancel := context.WithCancel(ctx)
	var workers sync.WaitGroup
	defer func() {
		cancel()
		workers.Wait()
	}()

	// One client can race the two address families. A completed handshake
	// alone doesn't tell us which connection will carry the payload.
	ready := make(chan *quicExchange)
	const candidates = 2
	failed := make(chan error, candidates)
	for range candidates {
		workers.Go(func() {
			for ctx.Err() == nil {
				conn, err := listener.Accept(ctx)
				if err != nil {
					failed <- err
					return
				}
				stream, err := conn.AcceptStream(ctx)
				if err == nil {
					select {
					case ready <- &quicExchange{Stream: stream, conn: conn, listener: true}:
						return
					case <-ctx.Done():
					}
				}
				discardQUICConnection(conn)
			}
		})
	}
	for {
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("wait for QUIC stream: %w", context.Cause(ctx))
		case err := <-failed:
			return nil, err
		case exchange := <-ready:
			return exchange, nil
		case event := <-failures:
			if err := writeNetworkEvent(cmd.ErrOrStderr(), presentation.Diagnostics(cmd), event); err != nil {
				return nil, err
			}
		}
	}
}

// An explicit transport leaves established sessions alive after listener
// closure, including sessions still queued by quic-go for Accept.
func closeQUICListener(listener *quic.Listener) error {
	if err := listener.Close(); err != nil {
		return fmt.Errorf("close QUIC listener: %w", err)
	}
	for {
		conn, err := listener.Accept(context.Background())
		if errors.Is(err, quic.ErrServerClosed) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("drain QUIC listener: %w", err)
		}
		discardQUICConnection(conn)
	}
}

func discardQUICConnection(conn *quic.Conn) {
	_ = conn.CloseWithError(1, "unused connection") //nolint:errcheck // A discarded candidate cannot fail the selected exchange.
}
