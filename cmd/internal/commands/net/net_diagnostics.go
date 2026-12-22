package net

import (
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"strconv"

	"github.com/sosheskaz/swys/cmd/internal/cli/tlsconfig"
	"github.com/sosheskaz/swys/internal/textdisplay"
)

func writeTCPConnectionDetails(output io.Writer, options textdisplay.Options, connection net.Conn) error {
	return writeNetworkEvent(output, options, fmt.Sprintf("connected tcp %s -> %s", connection.LocalAddr(), connection.RemoteAddr()))
}

func writeUDPConnectionDetails(output io.Writer, options textdisplay.Options, connection net.Conn) error {
	return writeNetworkEvent(output, options, fmt.Sprintf("connected udp %s -> %s", connection.LocalAddr(), connection.RemoteAddr()))
}

func writeTCPListeningDetails(output io.Writer, options textdisplay.Options, listener net.Listener) error {
	return writeNetworkEvent(output, options, fmt.Sprintf("listening tcp %s", listener.Addr()))
}

func writeUDPListeningDetails(output io.Writer, options textdisplay.Options, listener net.PacketConn) error {
	return writeNetworkEvent(output, options, fmt.Sprintf("listening udp %s", listener.LocalAddr()))
}

func writeUDPReceivedDetails(output io.Writer, options textdisplay.Options, local, remote net.Addr) error {
	return writeNetworkEvent(output, options, fmt.Sprintf("received udp %s <- %s", local, remote))
}

func writeTCPAcceptedDetails(output io.Writer, options textdisplay.Options, connection net.Conn) error {
	return writeNetworkEvent(output, options, fmt.Sprintf("accepted tcp %s <- %s", connection.LocalAddr(), connection.RemoteAddr()))
}

func writeTLSListeningDetails(output io.Writer, options textdisplay.Options, listener net.Listener) error {
	return writeNetworkEvent(output, options, fmt.Sprintf("listening tls %s", listener.Addr()))
}

func writeNetworkEvent(output io.Writer, options textdisplay.Options, event string) error {
	printer := textdisplay.New(output, options)
	printer.Line(event, textdisplay.Strong)
	return printer.Err()
}

type peerAddresses interface {
	LocalAddr() net.Addr
	RemoteAddr() net.Addr
}

func writeTLSConnectionDetails(
	output io.Writer, options textdisplay.Options, protocol string,
	connection peerAddresses, state *tls.ConnectionState, config *tls.Config,
) error {
	printer := textdisplay.New(output, options)
	printer.Heading(fmt.Sprintf("connected %s %s -> %s", protocol, connection.LocalAddr(), connection.RemoteAddr()))
	alpn := state.NegotiatedProtocol
	if alpn == "" {
		alpn = networkNoValue
	}
	// An enforced handshake has already verified the peer; a tolerated one is
	// rechecked so diagnostics report the outcome the insecure flag permitted.
	verified := "yes"
	if config.InsecureSkipVerify {
		if _, err := tlsconfig.VerifyPeer(state, config.RootCAs, config.ServerName); err != nil {
			verified = "no (" + escapeNetworkDiagnosticValue(err.Error()) + ")"
		}
	}
	printer.Section("TLS")
	printer.Fields([]textdisplay.Field{
		{Label: "version", Value: tls.VersionName(state.Version)},
		{Label: "cipher", Value: tls.CipherSuiteName(state.CipherSuite)},
		{Label: netALPNFlagName, Value: escapeNetworkDiagnosticValue(alpn)},
		{Label: "server name", Value: escapeNetworkDiagnosticValue(config.ServerName)},
		{Label: "verified", Value: verified},
	})
	return printer.Err()
}

func writeTLSAcceptedDetails(output io.Writer, options textdisplay.Options, protocol string, connection peerAddresses, state *tls.ConnectionState) error {
	printer := textdisplay.New(output, options)
	printer.Heading(fmt.Sprintf("accepted %s %s <- %s", protocol, connection.LocalAddr(), connection.RemoteAddr()))
	alpn, serverName := state.NegotiatedProtocol, state.ServerName
	if alpn == "" {
		alpn = networkNoValue
	}
	if serverName == "" {
		serverName = networkNoValue
	}
	clientVerified := "no"
	if len(state.VerifiedChains) > 0 {
		clientVerified = "yes"
	}
	printer.Section("TLS")
	printer.Fields([]textdisplay.Field{
		{Label: "version", Value: tls.VersionName(state.Version)},
		{Label: "cipher", Value: tls.CipherSuiteName(state.CipherSuite)},
		{Label: netALPNFlagName, Value: escapeNetworkDiagnosticValue(alpn)},
		{Label: "sni", Value: escapeNetworkDiagnosticValue(serverName)},
		{Label: "peer certificates", Value: strconv.Itoa(len(state.PeerCertificates))},
		{Label: "client chain verified", Value: clientVerified},
	})
	return printer.Err()
}

func escapeNetworkDiagnosticValue(value string) string {
	quoted := strconv.Quote(value)
	return quoted[1 : len(quoted)-1]
}
