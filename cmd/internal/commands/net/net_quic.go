package net

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/spf13/cobra"

	"github.com/sosheskaz/swys/cmd/internal/cli/commandio"
	"github.com/sosheskaz/swys/cmd/internal/cli/presentation"
	"github.com/sosheskaz/swys/cmd/internal/cli/settings"
	"github.com/sosheskaz/swys/internal/netconn"
	"github.com/sosheskaz/swys/internal/quicclient"
)

var (
	errEarlyQUICFinish      = errors.New("QUIC peer finished before input EOF")
	errUnconfirmedQUICWrite = errors.New("QUIC peer finished before request FIN; delivery unconfirmed")
)

func runNetConnectQUIC(cmd *cobra.Command, address string) (retErr error) {
	options, err := networkStreamOptionsFromCommand(cmd)
	if err != nil {
		return err
	}
	config, err := preparedTLSConfig(cmd)
	if err != nil {
		return err
	}
	resolver, err := netResolverFromCommand(cmd)
	if err != nil {
		return err
	}
	size, err := cmd.Flags().GetInt(settings.QUICPacketSizeFlag)
	if err != nil {
		return fmt.Errorf("read QUIC initial packet size: %w", err)
	}
	setup, cancel := commandio.NetworkSetupContext(cmd.Context(), options.timeout)
	defer cancel()
	conn, closeSession, err := quicclient.DialInteractive(setup, address, config, quicclient.Options{
		Resolver: resolver, InitialPacketSize: size,
	})
	if err != nil {
		return err
	}
	defer func() {
		// Only a successful exchange signals a clean close to the listener.
		if retErr != nil {
			retErr = errors.Join(retErr, conn.CloseWithError(1, "exchange failed"))
		}
		retErr = errors.Join(retErr, closeSession())
	}()
	stream, err := conn.OpenStreamSync(setup)
	cancel()
	if err != nil {
		return fmt.Errorf("open QUIC stream: %w", err)
	}
	if options.verbose {
		state := conn.ConnectionState().TLS
		if err := writeTLSConnectionDetails(cmd.ErrOrStderr(), presentation.Diagnostics(cmd), netProtocolQUIC, conn, &state, config); err != nil {
			return err
		}
	}
	return relayQUIC(cmd, &quicExchange{Stream: stream, conn: conn}, options)
}

func runNetListenQUIC(cmd *cobra.Command, address string) (retErr error) {
	options, err := networkStreamOptionsFromCommand(cmd)
	if err != nil {
		return err
	}
	config, err := preparedTLSConfig(cmd)
	if err != nil {
		return err
	}
	address, err = commandio.NormalizeListenAddress(address)
	if err != nil {
		return err
	}
	setup, cancel := commandio.NetworkSetupContext(cmd.Context(), options.timeout)
	defer cancel()
	transport, err := quicclient.Bind(setup, address)
	if err != nil {
		return err
	}
	defer func() { retErr = errors.Join(retErr, transport.Close(), transport.Conn.Close()) }()
	var failures <-chan string
	if options.verbose {
		failures = quicHandshakeFailures(transport)
	}
	listener, err := transport.Listen(config, &quic.Config{MaxIncomingStreams: 1, MaxIncomingUniStreams: -1, KeepAlivePeriod: 10 * time.Second})
	if err != nil {
		return fmt.Errorf("listen for QUIC: %w", err)
	}
	if options.verbose {
		if err := writeNetworkEvent(cmd.ErrOrStderr(), presentation.Diagnostics(cmd), fmt.Sprintf("listening quic %s", listener.Addr())); err != nil {
			return errors.Join(err, listener.Close())
		}
	}
	exchange, err := acceptQUICExchange(setup, cmd, listener, failures)
	cancel()
	if err = errors.Join(err, closeQUICListener(listener)); err != nil {
		return fmt.Errorf("accept QUIC: %w", err)
	}
	conn := exchange.conn
	defer func() {
		if retErr != nil {
			retErr = errors.Join(retErr, conn.CloseWithError(1, "exchange failed"))
		}
	}()
	if options.verbose {
		state := conn.ConnectionState().TLS
		if err := writeTLSAcceptedDetails(cmd.ErrOrStderr(), presentation.Diagnostics(cmd), netProtocolQUIC, conn, &state); err != nil {
			return err
		}
	}
	return relayQUIC(cmd, exchange, options)
}

// A stream FIN only queues the final bytes. Closing the QUIC session right
// afterwards can discard them. The listener delays its FIN until it reads
// the client's EOF, then waits for the client's clean connection close.
type quicExchange struct {
	*quic.Stream
	conn       *quic.Conn
	drainStart time.Time
	inputEOF   atomic.Bool
	finStarted atomic.Bool
	listener   bool
}

// LocalAddr returns the local UDP endpoint.
func (q *quicExchange) LocalAddr() net.Addr { return q.conn.LocalAddr() }

// RemoteAddr returns the peer UDP endpoint.
func (q *quicExchange) RemoteAddr() net.Addr { return q.conn.RemoteAddr() }

func (q *quicExchange) Read(p []byte) (int, error) {
	n, err := q.Stream.Read(p)
	if errors.Is(err, io.EOF) {
		if !q.listener && !q.finStarted.Load() {
			if q.inputEOF.Load() {
				return n, errUnconfirmedQUICWrite
			}
			return n, errEarlyQUICFinish
		}
		return n, io.EOF
	}
	if err != nil {
		return n, fmt.Errorf("read QUIC stream: %w", err)
	}
	return n, nil
}

// ReadFrom sends the client FIN in the copy goroutine. Waiting until the
// relay selects the send result leaves a window for a valid peer response
// to be mistaken for a premature one.
func (q *quicExchange) ReadFrom(input io.Reader) (int64, error) {
	if !q.listener {
		input = quicInput{Reader: input, eof: &q.inputEOF}
	}
	n, err := io.Copy(q.Stream, input)
	if err != nil {
		return n, fmt.Errorf("send QUIC stream: %w", err)
	}
	if !q.listener {
		q.finStarted.Store(true)
		if err := q.Stream.Close(); err != nil {
			return n, fmt.Errorf("finish QUIC request: %w", err)
		}
	}
	return n, nil
}

// CloseWrite starts the listener response drain. The sender already closed
// the client write side, even if the relay selected the peer result first.
func (q *quicExchange) CloseWrite() error {
	if q.listener {
		q.drainStart = time.Now()
	}
	return nil
}

// Close unblocks a pending read on relay failure. After EOF this is a no-op.
// The session owner closes the connection after relay.
func (q *quicExchange) Close() error {
	q.CancelRead(1)
	return nil
}

// EOF can accompany the last chunk, before a flow-controlled write
// finishes. Distinguish this from a peer interrupting an open input.
type quicInput struct {
	io.Reader
	eof *atomic.Bool
}

func (in quicInput) Read(p []byte) (int, error) {
	n, err := in.Reader.Read(p)
	if errors.Is(err, io.EOF) {
		in.eof.Store(true)
	}
	return n, err //nolint:wrapcheck // Keep the input error unchanged for io.Copy.
}

func relayQUIC(cmd *cobra.Command, q *quicExchange, options networkStreamOptions) error {
	if options.receiveOnly {
		q.drainStart = time.Now()
	}
	// After a stream FIN the relay may still be waiting on local input.
	// A session close must interrupt that wait even if no further I/O occurs.
	relayCtx, cancel := context.WithCancelCause(cmd.Context())
	stop := context.AfterFunc(q.conn.Context(), func() { cancel(context.Cause(q.conn.Context())) })
	defer stop()
	defer cancel(nil)
	err := netconn.RelayWithOptions(relayCtx, q, cmd.InOrStdin(), cmd.OutOrStdout(),
		netconn.RelayOptions{Wait: options.wait, CloseWrite: true, Duplex: true, ReceiveOnly: options.receiveOnly})
	if err != nil || !q.listener {
		return err
	}
	if err := q.Stream.Close(); err != nil {
		return fmt.Errorf("finish QUIC response: %w", err)
	}
	ctx := cmd.Context()
	if options.wait > 0 {
		var cancel context.CancelFunc
		if q.drainStart.IsZero() {
			q.drainStart = time.Now()
		}
		ctx, cancel = context.WithDeadlineCause(ctx, q.drainStart.Add(options.wait), netconn.ErrDrainTimeout)
		defer cancel()
	}
	select {
	case <-ctx.Done():
		return fmt.Errorf("wait for QUIC peer close: %w", context.Cause(ctx))
	case <-q.conn.Context().Done():
		cause := context.Cause(q.conn.Context())
		var appErr *quic.ApplicationError
		if errors.As(cause, &appErr) && appErr.Remote && appErr.ErrorCode == 0 {
			return nil
		}
		return fmt.Errorf("QUIC peer did not confirm completion: %w", cause)
	}
}
