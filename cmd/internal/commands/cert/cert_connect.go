package cert

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"github.com/sosheskaz/swys/cmd/internal/cli/certinput"
	"github.com/sosheskaz/swys/cmd/internal/cli/commandio"
	"github.com/sosheskaz/swys/cmd/internal/cli/encoding"
	"github.com/sosheskaz/swys/cmd/internal/cli/settings"
	"github.com/sosheskaz/swys/cmd/internal/cli/tlsconfig"
	"github.com/sosheskaz/swys/internal/asym"
	"github.com/sosheskaz/swys/internal/netconn"
	"github.com/sosheskaz/swys/internal/quicclient"
)

const (
	certNoServerNameFlagName = "no-servername"
	certResolveFlagName      = "resolve"
	certQUICFlagName         = "quic"
	certTLSMinFlagName       = "tls-min"
	certTLSMaxFlagName       = "tls-max"
	certTLS12                = "1.2"
	certTLS13                = "1.3"
)

var (
	certTLSVersions = map[string]uint16{
		"1.0":     tls.VersionTLS10,
		"1.1":     tls.VersionTLS11,
		certTLS12: tls.VersionTLS12,
		certTLS13: tls.VersionTLS13,
	}
	certTLSVersionDescriptions = map[string]string{
		"1.0":     "TLS 1.0 (legacy)",
		"1.1":     "TLS 1.1 (legacy)",
		certTLS12: "TLS 1.2",
		certTLS13: "TLS 1.3",
	}
)

func newConnectCmd(lifecycle *commandio.Lifecycle) *cobra.Command {
	cmd := commandio.NetworkCommand(commandio.StructuredOutputCommand(&cobra.Command{
		Annotations: lifecycle.FlagCompletions.Annotations(),
		Aliases:     []string{"c", "conn"},
		Use:         "connect host:port",
		Short:       "Fetch and display certificates from a TLS connection",
		RunE:        runPreparedInspection,
	}, certFormatNames))
	commandio.AddOutputEncodingFlag(cmd)
	addCertificateSelection(cmd, asym.SelectLeaf)
	addCertificateCAFlags(lifecycle, cmd)
	cmd.Flags().String(tlsconfig.ServerNameFlagName, "", "TLS SNI and verification name (default endpoint host)")
	cmd.Flags().Bool(certNoServerNameFlagName, false, "send no SNI; verification uses the endpoint host")
	cmd.MarkFlagsMutuallyExclusive(tlsconfig.ServerNameFlagName, certNoServerNameFlagName)
	mustRegisterCertificateCompletion(cmd, tlsconfig.ServerNameFlagName, cobra.NoFileCompletions)
	cmd.Flags().Bool(certQUICFlagName, false, "inspect a QUIC handshake over UDP (requires TLS 1.3)")
	settings.AddQUICPacketSize(cmd, new(int), false)
	cmd.Flags().String(tlsconfig.ALPNFlagName, "", "comma-separated TLS ALPN protocols to offer (default h3 with --quic, none over TCP)")
	mustRegisterCertificateCompletion(cmd, tlsconfig.ALPNFlagName, func(c *cobra.Command, _ []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		if quic, err := c.Flags().GetBool(certQUICFlagName); err == nil && quic {
			return tlsconfig.CompleteQUICALPN(toComplete)
		}
		return tlsconfig.CompleteALPN(toComplete)
	})
	cmd.Flags().String(certTLSMinFlagName, "", "minimum TLS version: 1.0, 1.1, 1.2, or 1.3 (default 1.2 over TCP, always 1.3 with --quic)")
	cmd.Flags().String(certTLSMaxFlagName, "", "maximum TLS version to offer: 1.0, 1.1, 1.2, or 1.3 (default 1.3)")
	for _, name := range []string{certTLSMinFlagName, certTLSMaxFlagName} {
		commandio.RegisterDescribedFlagCompletion(cmd, name, func() []string {
			return slices.Sorted(maps.Keys(certTLSVersions))
		}, certTLSVersionDescriptions)
	}
	cmd.Flags().String(tlsconfig.CertFlagName, "", "TLS client certificate chain PEM path, or - for stdin")
	cmd.Flags().StringP(tlsconfig.KeyFlagName, "k", "", "TLS client private key path, or - for stdin")
	for _, name := range []string{tlsconfig.CertFlagName, tlsconfig.KeyFlagName} {
		if err := cmd.MarkFlagFilename(name); err != nil {
			panic(err)
		}
		mustRegisterCertificateCompletion(cmd, name, completeCertificateArtifact(name))
	}
	addCertificateArtifactEncodingFlags(lifecycle, cmd, tlsconfig.CertFlagName, tlsconfig.KeyFlagName)
	cmd.Flags().StringArray(certResolveFlagName, nil, "override HOST:PORT with ADDRESS[,ADDRESS]; repeatable")
	mustRegisterCertificateCompletion(cmd, certResolveFlagName, cobra.NoFileCompletions)
	registerInspectionSettings(lifecycle, cmd)
	versions := slices.Sorted(maps.Keys(certTLSVersions))
	lifecycle.Settings.Register(cmd,
		settings.Rule{Name: commandio.ConnectTimeoutFlagName, Fallback: "network.connect-timeout"},
		settings.QUICPacketSizeRule(func(c *cobra.Command) bool {
			quic, err := c.Flags().GetBool(certQUICFlagName)
			return err == nil && quic
		}),
		settings.Rule{Name: tlsconfig.ALPNFlagName, Applicable: func(c *cobra.Command) bool {
			quic, err := c.Flags().GetBool(certQUICFlagName)
			return err == nil && !quic
		}, Validate: func(value string) error {
			if _, err := tlsconfig.ParseALPN(value, errInvalidCertificateFlags); err != nil {
				return fmt.Errorf("parse ALPN: %w", err)
			}
			return nil
		}},
		settings.Rule{Name: certTLSMinFlagName, Choices: versions, Builtin: certTLS12},
		settings.Rule{Name: certTLSMaxFlagName, Choices: versions, Builtin: certTLS13},
	)
	lifecycle.Settings.Check(cmd, func(get func(string) string) error {
		return checkTLSVersionRange(certTLSVersions[get(certTLSMinFlagName)], certTLSVersions[get(certTLSMaxFlagName)])
	})
	lifecycle.Settings.Explicit(cmd, tlsconfig.ServerNameFlagName, certNoServerNameFlagName, tlsconfig.CertFlagName,
		tlsconfig.KeyFlagName, certResolveFlagName, certQUICFlagName)
	cmd.ValidArgsFunction = cobra.NoFileCompletions
	return cmd
}

func validateCertConnectFlags(cmd *cobra.Command) error {
	if err := validateInspectionFlags(cmd); err != nil {
		return err
	}
	if err := validateCertificateCAFlags(cmd); err != nil {
		return err
	}
	serverName, err := cmd.Flags().GetString(tlsconfig.ServerNameFlagName)
	if err != nil {
		return fmt.Errorf("read servername flag: %w", err)
	}
	if cmd.Flags().Changed(tlsconfig.ServerNameFlagName) && serverName == "" {
		return fmt.Errorf("%w: --servername requires a name; use --no-servername to omit SNI", errInvalidCertificateFlags)
	}
	if _, err := connectHandshakeFromCommand(cmd); err != nil {
		return err
	}
	if err := validateConnectClientIdentity(cmd); err != nil {
		return err
	}
	if _, err := connectResolver(cmd); err != nil {
		return err
	}
	return certinput.ValidatePaths(cmd, "ca", tlsconfig.CertFlagName, tlsconfig.KeyFlagName)
}

func connectResolver(cmd *cobra.Command) (netconn.Resolver, error) {
	values, err := cmd.Flags().GetStringArray(certResolveFlagName)
	if err != nil {
		return nil, fmt.Errorf("read resolve flag: %w", err)
	}
	resolver, err := netconn.ParseResolves(values)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errInvalidCertificateFlags, err)
	}
	return resolver, nil
}

type connectHandshake struct {
	config            *tls.Config
	quic              bool
	initialPacketSize int
}

func connectHandshakeFromCommand(cmd *cobra.Command) (*connectHandshake, error) {
	quic, err := cmd.Flags().GetBool(certQUICFlagName)
	if err != nil {
		return nil, fmt.Errorf("read quic flag: %w", err)
	}
	size, err := cmd.Flags().GetInt(settings.QUICPacketSizeFlag)
	if err != nil {
		return nil, fmt.Errorf("read QUIC initial packet size: %w", err)
	}
	if err := settings.ValidateQUICPacketSize(cmd, size, quic, "--quic"); err != nil {
		return nil, fmt.Errorf("%w: %w", errInvalidCertificateFlags, err)
	}
	config, err := connectTLSConfig(cmd)
	if err != nil {
		return nil, err
	}
	if !quic {
		return &connectHandshake{config: config}, nil
	}
	if config.MaxVersion != 0 && config.MaxVersion < tls.VersionTLS13 {
		return nil, fmt.Errorf("%w: --quic requires TLS 1.3, increase --tls-max", errInvalidCertificateFlags)
	}
	config.MinVersion = tls.VersionTLS13
	if len(config.NextProtos) == 0 {
		if cmd.Flags().Changed(tlsconfig.ALPNFlagName) {
			return nil, fmt.Errorf("%w: --quic requires a nonempty --alpn list", errInvalidCertificateFlags)
		}
		config.NextProtos = []string{"h3"}
	}
	return &connectHandshake{config: config, quic: true, initialPacketSize: size}, nil
}

// Unset versions keep crypto/tls client defaults.
func connectTLSConfig(cmd *cobra.Command) (*tls.Config, error) {
	alpn, err := cmd.Flags().GetString(tlsconfig.ALPNFlagName)
	if err != nil {
		return nil, fmt.Errorf("read alpn flag: %w", err)
	}
	protocols, err := tlsconfig.ParseALPN(alpn, errInvalidCertificateFlags)
	if err != nil {
		return nil, err
	}
	config := &tls.Config{NextProtos: protocols}
	for _, version := range []struct {
		target *uint16
		name   string
	}{
		{target: &config.MinVersion, name: certTLSMinFlagName},
		{target: &config.MaxVersion, name: certTLSMaxFlagName},
	} {
		value, err := cmd.Flags().GetString(version.name)
		if err != nil {
			return nil, fmt.Errorf("read %s flag: %w", version.name, err)
		}
		if value == "" && !cmd.Flags().Changed(version.name) {
			continue
		}
		parsed, ok := certTLSVersions[value]
		if !ok {
			return nil, fmt.Errorf("%w: --%s %q (valid: 1.0, 1.1, 1.2, 1.3)", errInvalidCertificateFlags, version.name, value)
		}
		*version.target = parsed
	}
	if err := checkTLSVersionRange(config.MinVersion, config.MaxVersion); err != nil {
		return nil, err
	}
	return config, nil
}

func checkTLSVersionRange(minimum, maximum uint16) error {
	// crypto/tls keeps its TLS 1.2 floor while MinVersion is unset.
	if minimum == 0 {
		minimum = tls.VersionTLS12
	}
	if maximum != 0 && minimum > maximum {
		return fmt.Errorf("%w: --%s (default 1.2) cannot exceed --%s", errInvalidCertificateFlags, certTLSMinFlagName, certTLSMaxFlagName)
	}
	return nil
}

func validateConnectClientIdentity(cmd *cobra.Command) error {
	certPath, err := cmd.Flags().GetString(tlsconfig.CertFlagName)
	if err != nil {
		return fmt.Errorf("read cert flag: %w", err)
	}
	keyPath, err := cmd.Flags().GetString(tlsconfig.KeyFlagName)
	if err != nil {
		return fmt.Errorf("read key flag: %w", err)
	}
	if (certPath == "") != (keyPath == "") {
		return fmt.Errorf("%w: --cert and --key must be specified together", errInvalidCertificateFlags)
	}
	if err := validateCertificateArtifactEncodings(cmd, tlsconfig.CertFlagName, tlsconfig.KeyFlagName); err != nil {
		return err
	}
	var stdinOwners []string
	for _, name := range []string{"ca", tlsconfig.CertFlagName, tlsconfig.KeyFlagName} {
		path, err := cmd.Flags().GetString(name)
		if err != nil {
			return fmt.Errorf("read %s flag: %w", name, err)
		}
		if path == "-" {
			stdinOwners = append(stdinOwners, "--"+name)
		}
	}
	if len(stdinOwners) > 1 {
		return fmt.Errorf("%w: only one of --ca, --cert, or --key can read stdin (got %s)", ErrCertificateInputSelection, strings.Join(stdinOwners, ", "))
	}
	return nil
}

func prepareConnectedCertificates(cmd *cobra.Command, _ io.Reader) ([]byte, error) {
	address := cmd.Flags().Args()[0]
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return nil, fmt.Errorf("parse TLS address %q: %w", address, err)
	}
	sni, verificationName, err := connectServerNames(cmd, host)
	if err != nil {
		return nil, err
	}
	timeout, err := cmd.Flags().GetDuration(commandio.ConnectTimeoutFlagName)
	if err != nil {
		return nil, fmt.Errorf("read connect-timeout flag: %w", err)
	}
	handshake, err := connectHandshakeFromCommand(cmd)
	if err != nil {
		return nil, err
	}
	resolver, err := connectResolver(cmd)
	if err != nil {
		return nil, err
	}
	config := handshake.config
	config.InsecureSkipVerify = true // #nosec G402 -- cert connect retrieves the peer chain before reporting verification.
	config.ServerName = sni
	options := &x509.VerifyOptions{DNSName: verificationName}
	if err := addConnectVerificationRoots(cmd, options); err != nil {
		return nil, err
	}
	identity, hasIdentity, err := tlsconfig.ClientIdentityFromCommand(cmd)
	if err != nil {
		return nil, err
	}
	if hasIdentity {
		config.Certificates = []tls.Certificate{identity}
	}
	// Preparation precedes RunE, so its connection needs its own setup deadline.
	ctx, cancel := commandio.NetworkSetupContext(cmd.Context(), timeout)
	defer cancel()
	connection := &asym.CertificateConnection{Endpoint: address, Transport: "tcp"}
	if handshake.quic {
		connection.Transport = "quic"
	}
	certs, err := handshake.peerCertificates(ctx, address, resolver)
	if err == nil && len(certs) == 0 {
		err = errNoPeerCertificates
	}
	if err != nil {
		connection.Error = err.Error()
		return nil, errors.Join(err, writeConnectionFailure(cmd, connection))
	}
	connection.Complete = true
	return prepareInspection(cmd, certs, options, "peer", connection)
}

// Preparation still owns the original stdout. A failed retrieval must never
// open the requested file, even when it produces a JSON report.
func writeConnectionFailure(cmd *cobra.Command, connection *asym.CertificateConnection) error {
	formatter, err := certFormatterFromCommand(cmd)
	if err != nil {
		return err
	}
	if _, ok := formatter.(*asym.JSONFormatter); !ok {
		return nil
	}
	selection, err := cmd.Flags().GetString("select")
	if err != nil {
		return fmt.Errorf("read selection flag: %w", err)
	}
	var output bytes.Buffer
	if err := formatter.FormatReport(&asym.CertificateReport{Connection: connection, Selection: selection}, &output); err != nil {
		return err
	}
	name, err := cmd.Flags().GetString(commandio.EncodingFlagName)
	if err != nil {
		return fmt.Errorf("read encoding flag: %w", err)
	}
	encode, err := encoding.GetOutputEncoder(name)
	if err != nil {
		return err
	}
	// Detect short writes beneath encoders that only check the returned error.
	writer, closer := encode(io.MultiWriter(cmd.OutOrStdout()))
	_, writeErr := output.WriteTo(writer)
	if closer != nil {
		writeErr = errors.Join(writeErr, closer.Close())
	}
	if writeErr != nil {
		return fmt.Errorf("write certificate connection report: %w", writeErr)
	}
	return nil
}

func (h *connectHandshake) peerCertificates(ctx context.Context, address string, resolver netconn.Resolver) ([]*x509.Certificate, error) {
	if h.quic {
		connection, closeQUIC, err := quicclient.Dial(ctx, address, h.config, quicclient.Options{
			Resolver: resolver, InitialPacketSize: h.initialPacketSize,
		})
		if err != nil {
			return nil, err
		}
		defer closeQUIC() //nolint:errcheck // peer certificates are already in memory
		return connection.ConnectionState().TLS.PeerCertificates, nil
	}

	// Unlike net connect, inspection does not wait for a listener by retrying refusals.
	connection, err := netconn.Dialer{Resolver: resolver}.DialTLS(ctx, address, h.config)
	if err != nil {
		return nil, err
	}
	defer connection.Close() //nolint:errcheck // peer certificates are already in memory
	return connection.ConnectionState().PeerCertificates, nil
}

// connectServerNames returns the SNI to send and the name to verify; omitting
// SNI keeps verification on the endpoint host.
func connectServerNames(cmd *cobra.Command, host string) (string, string, error) {
	serverName, err := cmd.Flags().GetString(tlsconfig.ServerNameFlagName)
	if err != nil {
		return "", "", fmt.Errorf("read servername flag: %w", err)
	}
	omit, err := cmd.Flags().GetBool(certNoServerNameFlagName)
	if err != nil {
		return "", "", fmt.Errorf("read no-servername flag: %w", err)
	}
	switch {
	case omit:
		return "", host, nil
	case serverName != "":
		return serverName, serverName, nil
	default:
		return host, host, nil
	}
}

// addConnectVerificationRoots keeps nil roots, and therefore the platform
// verifier, unless custom anchors were supplied; --system-ca alone is that default.
func addConnectVerificationRoots(cmd *cobra.Command, options *x509.VerifyOptions) error {
	caPath, err := tlsconfig.CAPath(cmd)
	if err != nil {
		return err
	}
	caData, err := cmd.Flags().GetString(certCADataFlagName)
	if err != nil {
		return fmt.Errorf("read ca-data flag: %w", err)
	}
	if caPath == "" && caData == "" {
		return nil
	}
	trust, err := certVerificationRoots(cmd, nil)
	if err != nil {
		return err
	}
	options.Roots = trust.roots
	return nil
}
