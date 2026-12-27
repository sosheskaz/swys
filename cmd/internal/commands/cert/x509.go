package cert

import (
	"embed"
	"fmt"
	"io"

	"github.com/spf13/cobra"

	"github.com/sosheskaz/swys/cmd/internal/cli/artifact"
	"github.com/sosheskaz/swys/cmd/internal/cli/commandio"
	"github.com/sosheskaz/swys/cmd/internal/cli/help"
	"github.com/sosheskaz/swys/cmd/internal/cli/settings"
	"github.com/sosheskaz/swys/internal/asym"
)

//go:embed guides
var certGuideFiles embed.FS

const certInspectCommandName = "inspect"

// NewCommand constructs the certificate command family for one root lifecycle.
func NewCommand(lifecycle *commandio.Lifecycle) *cobra.Command {
	certCmd := &cobra.Command{
		Aliases: []string{"x509", "certificate", "x.509"},
		Use:     "cert",
		Short:   "Manage X.509 certificates and asymmetric keys",
	}
	help.ConfigureBranch(certCmd)
	inspect := newCertInspectCmd(lifecycle)
	connect := newConnectCmd(lifecycle)
	create := newCertCreateCmd(lifecycle)
	csr := newCertCSRCmd(lifecycle)
	verify := newCertVerifyCmd(lifecycle)
	match := newCertMatchCmd(lifecycle)
	keygen := newCertKeygenCmd(lifecycle)
	keyPublic := newKeyPublicCmd(lifecycle)
	keyInspect := newKeyInspectCmd(lifecycle)
	keyConvert := newKeyConvertCmd(lifecycle)
	certCmd.AddCommand(inspect, connect, create, csr, verify, match, keygen, keyPublic, keyInspect, keyConvert)
	lifecycle.RegisterCompletion(func(command *cobra.Command, args []string) {
		prepareCertificateCompletion(command, args, create)
		prepareCertificateArtifactEncodingCompletion(command, args)
	})
	lifecycle.Register(keygen, commandio.Behavior{
		SupportsOutput: true, Validate: validateCertificateFlags(validateCertKeygenFlags),
		Destination: &commandio.DestinationBehavior{Prepare: prepareGeneratedPublicOutput},
	})
	lifecycle.Register(keyPublic, commandio.Behavior{
		SupportsInput:  true,
		SupportsOutput: true,
		Validate: func(cmd *cobra.Command) error {
			_, err := keyPublicTargetFromCommand(cmd, "to")
			if err != nil {
				return fmt.Errorf("validate key flags: %w", err)
			}
			return nil
		},
		Prepare: prepareKeyPublicOutput,
	})
	lifecycle.Register(keyInspect, commandio.Behavior{
		SupportsInput:  true,
		SupportsOutput: true,
		Validate: func(cmd *cobra.Command) error {
			_, err := keyFormatterFromCommand(cmd)
			return err
		},
		Prepare: prepareKeyInspectionOutput,
	})
	lifecycle.Register(keyConvert, commandio.Behavior{
		SupportsInput:  true,
		SupportsOutput: true,
		Validate: func(cmd *cobra.Command) error {
			_, err := keyConversionTargetFromCommand(cmd)
			if err != nil {
				return fmt.Errorf("validate key flags: %w", err)
			}
			return nil
		},
		Prepare: prepareKeyConversionOutput,
		Destination: &commandio.DestinationBehavior{Sensitive: func(cmd *cobra.Command) (bool, error) {
			target, err := keyConversionTargetFromCommand(cmd)
			if err != nil {
				return false, err
			}
			return !isPublicKeyFormat(target), nil
		}},
	})
	lifecycle.Register(inspect, commandio.Behavior{
		SupportsInput:  true,
		SupportsOutput: true,
		Validate:       validateCertInspectFlags,
		Prepare:        prepareInspectedCertificates,
	})
	lifecycle.Register(connect, commandio.Behavior{
		SupportsOutput: true,
		UsesStdin:      func(cmd *cobra.Command) bool { return certificateStdinOwnedByOtherFlag(cmd, "") },
		Validate: func(cmd *cobra.Command) error {
			if err := commandio.ValidateNetworkTimeout(cmd); err != nil {
				return fmt.Errorf("validate network flags: %w", err)
			}
			return validateCertConnectFlags(cmd)
		},
		Prepare: prepareConnectedCertificates,
	})
	lifecycle.Register(create, commandio.Behavior{
		SupportsInput:  true,
		SupportsOutput: true,
		UsesStdin:      certificateOperandUsesStdin,
		Validate:       validateCertificateFlags(validateCertificateCreateFlags),
		Prepare:        prepareCertificateOutput,
	})
	lifecycle.Register(csr, commandio.Behavior{
		SupportsInput:  true,
		SupportsOutput: true,
		UsesStdin:      certificateOperandUsesStdin,
		Validate:       validateCertificateFlags(validateCertificateCSRFlags),
		Prepare:        prepareCertificateRequestOutput,
	})
	lifecycle.Register(verify, commandio.Behavior{
		SupportsInput:  true,
		SupportsOutput: true,
		UsesStdin:      func(cmd *cobra.Command) bool { return certificateStdinOwnedByOtherFlag(cmd, "") },
		Validate:       validateCertificateFlags(validateCertVerifyFlags),
		Prepare: func(cmd *cobra.Command, input io.Reader) ([]byte, error) {
			return prepareCertificateReport(cmd, input, prepareCertVerifyReport)
		},
	})
	lifecycle.Register(match, commandio.Behavior{
		SupportsInput:  true,
		SupportsOutput: true,
		UsesStdin:      certificateOperandUsesStdin,
		Validate:       validateCertificateFlags(validateCertMatchFlags),
		Prepare: func(cmd *cobra.Command, input io.Reader) ([]byte, error) {
			return prepareCertificateReport(cmd, input, prepareCertMatchReport)
		},
	})
	if err := help.RegisterGuides(certCmd, certGuideFiles); err != nil {
		panic(err)
	}
	return certCmd
}

func validateCertificateFlags(validate func(*cobra.Command) error) func(*cobra.Command) error {
	return func(cmd *cobra.Command) error {
		if err := validate(cmd); err != nil {
			return fmt.Errorf("validate certificate flags: %w", err)
		}
		return nil
	}
}

func certificateCreateUsesCSR(cmd *cobra.Command) bool {
	value, err := cmd.Flags().GetString(csrFlagName)
	return err == nil && value != ""
}

func newCertInspectCmd(lifecycle *commandio.Lifecycle) *cobra.Command {
	certInspectCmd := commandio.StructuredOutputCommand(&cobra.Command{
		Annotations: lifecycle.FlagCompletions.Annotations(),
		Use:         certInspectCommandName,
		Short:       "Inspect X.509 certificates",
		Args:        cobra.NoArgs,
		RunE:        runPreparedInspection,
	}, certFormatNames)
	commandio.AddInputEncodingFlag(certInspectCmd)
	commandio.AddOutputEncodingFlag(certInspectCmd)
	addCertificateSelection(certInspectCmd, asym.SelectFullChain)
	registerInspectionSettings(lifecycle, certInspectCmd)
	certInspectCmd.ValidArgsFunction = cobra.NoFileCompletions
	return certInspectCmd
}

func registerInspectionSettings(lifecycle *commandio.Lifecycle, cmd *cobra.Command) {
	lifecycle.Settings.Register(cmd,
		settings.Rule{Name: commandio.FormatFlagName, Choices: certFormatNames()},
		settings.Rule{Name: "select", Validate: asym.ValidateCertificateSelection},
	)
}

func prepareInspectedCertificates(cmd *cobra.Command, input io.Reader) ([]byte, error) {
	data, err := artifact.Read(input, artifact.MaxCertificateBytes)
	if err != nil {
		return nil, fmt.Errorf("read certificate input: %w", err)
	}
	certs, err := parseCertificateArtifact(data)
	if err != nil {
		return nil, err
	}
	return prepareInspection(cmd, certs, nil, "input", nil)
}
