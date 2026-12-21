package cert

import (
	"crypto/x509"
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"github.com/sosheskaz/swys/cmd/internal/cli/artifact"
	"github.com/sosheskaz/swys/cmd/internal/cli/certinput"
	"github.com/sosheskaz/swys/cmd/internal/cli/commandio"
	"github.com/sosheskaz/swys/cmd/internal/cli/tlsconfig"
)

const certCADataFlagName = "ca-data"

func addCertificateCAFlags(lifecycle *commandio.Lifecycle, cmd *cobra.Command) {
	cmd.Flags().String("ca", "", "trust anchors file path (PEM or DER), or - for stdin; use --ca-data for literal content")
	cmd.Flags().String(certCADataFlagName, "", "literal trust anchors (PEM or encoded PEM/DER); decoded by --ca-encoding")
	cmd.Flags().Bool("system-ca", false, "combine system roots with --ca or --ca-data (custom roots otherwise replace system roots)")
	cmd.MarkFlagsMutuallyExclusive("ca", certCADataFlagName)
	if err := cmd.MarkFlagFilename("ca"); err != nil {
		panic(err)
	}
	mustRegisterCertificateCompletion(cmd, "ca", completeCertificateArtifact("ca"))
	mustRegisterCertificateCompletion(cmd, certCADataFlagName, cobra.NoFileCompletions)
	lifecycle.Settings.Explicit(cmd, "ca", certCADataFlagName, "system-ca")
	addCertificateArtifactEncodingFlags(lifecycle, cmd, "ca")
}

func validateCertificateCAFlags(cmd *cobra.Command) error {
	if _, err := tlsconfig.CAPath(cmd); err != nil {
		return fmt.Errorf("%w: %w", errInvalidCertificateFlags, err)
	}
	data, err := cmd.Flags().GetString(certCADataFlagName)
	if err != nil {
		return fmt.Errorf("read ca-data flag: %w", err)
	}
	if cmd.Flags().Changed(certCADataFlagName) && data == "" {
		return fmt.Errorf("%w: --ca-data requires nonempty literal certificate content", errInvalidCertificateFlags)
	}
	return validateCertificateArtifactEncodings(cmd, "ca")
}

func validateCertInspectFlags(cmd *cobra.Command) error {
	if err := validateInspectionFlags(cmd); err != nil {
		return err
	}
	return certinput.ValidatePaths(cmd)
}

func validateCertificateChainInputSelection(cmd *cobra.Command, sources ...string) error {
	inputPath, err := cmd.Flags().GetString("input")
	if err != nil {
		return fmt.Errorf("read input flag: %w", err)
	}
	owners := 0
	if inputPath == "" || inputPath == "-" {
		owners++
	}
	for _, name := range sources {
		path, err := cmd.Flags().GetString(name)
		if err != nil {
			return fmt.Errorf("read %s flag: %w", name, err)
		}
		if path == "-" {
			owners++
		}
	}
	if owners > 1 {
		return fmt.Errorf("%w: certificate chain and --%s must have at most one stdin owner", ErrCertificateInputSelection, strings.Join(sources, ", --"))
	}
	return nil
}

type certificateTrust struct {
	roots          *x509.CertPool
	explicit       []*x509.Certificate
	excludedAnchor bool
}

func certVerificationRoots(cmd *cobra.Command, nonterminal []*x509.Certificate) (certificateTrust, error) {
	caPath, err := tlsconfig.CAPath(cmd)
	if err != nil {
		return certificateTrust{}, err
	}
	caData, err := cmd.Flags().GetString(certCADataFlagName)
	if err != nil {
		return certificateTrust{}, fmt.Errorf("read ca-data flag: %w", err)
	}
	includeSystem, err := cmd.Flags().GetBool("system-ca")
	if err != nil {
		return certificateTrust{}, fmt.Errorf("read system-ca flag: %w", err)
	}
	var roots *x509.CertPool
	if (caPath == "" && caData == "") || includeSystem {
		roots, err = x509.SystemCertPool()
		if err != nil {
			return certificateTrust{}, fmt.Errorf("load system certificate pool: %w", err)
		}
		roots = roots.Clone()
	} else {
		roots = x509.NewCertPool()
	}
	var certificates []*x509.Certificate
	source := "ca"
	if caData != "" {
		source = certCADataFlagName
		certificates, err = readCertificateCAData(cmd, caData)
	} else if caPath != "" {
		certificates, err = readCertificateBundle(cmd, "ca", caPath)
	}
	if err != nil {
		return certificateTrust{}, fmt.Errorf("read --%s: %w", source, err)
	}
	trust := certificateTrust{roots: roots}
	trust.addAnchors(certificates, nonterminal, includeSystem)
	return trust, nil
}

func (trust *certificateTrust) addAnchors(anchors, nonterminal []*x509.Certificate, includeSystem bool) {
	if len(anchors) == 0 {
		return
	}
	// A matching path cannot end before the last supplied certificate. In particular,
	// trusting the leaf here would make Go stop without trying any of its issuers.
	exclude := make(map[string]bool, len(nonterminal))
	for _, certificate := range nonterminal {
		exclude[string(certificate.Raw)] = true
	}
	for _, anchor := range anchors {
		if exclude[string(anchor.Raw)] {
			trust.excludedAnchor = true
			continue
		}
		trust.roots.AddCert(anchor)
		if includeSystem && len(nonterminal) > 0 {
			trust.explicit = append(trust.explicit, anchor)
		}
	}
}

func readCertificateCAData(cmd *cobra.Command, value string) ([]*x509.Certificate, error) {
	decoder, err := certificateArtifactDecoder(cmd, "ca")
	if err != nil {
		return nil, err
	}
	data, err := artifact.Read(decoder(strings.NewReader(value)), artifact.MaxCertificateBytes)
	if err != nil {
		return nil, err
	}
	return parseCertificateArtifact(data)
}
