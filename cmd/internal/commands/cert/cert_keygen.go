package cert

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"github.com/sosheskaz/swys/cmd/internal/cli/artifact"
	"github.com/sosheskaz/swys/cmd/internal/cli/commandio"
	"github.com/sosheskaz/swys/cmd/internal/cli/flagcompletion"
	"github.com/sosheskaz/swys/cmd/internal/cli/settings"
	"github.com/sosheskaz/swys/internal/asym"
)

var generatedPublicFormats = map[string]asym.KeyFormat{
	string(asym.KeyFormatOpenSSH): asym.KeyFormatOpenSSH,
	string(asym.KeyFormatPKIXDER): asym.KeyFormatPKIXDER,
	string(asym.KeyFormatPKIXPEM): asym.KeyFormatPKIXPEM,
}

func generatedPublicFormatFromCommand(cmd *cobra.Command) (asym.KeyFormat, error) {
	name, err := cmd.Flags().GetString("public-format")
	if err != nil {
		return "", fmt.Errorf("read public-format flag: %w", err)
	}
	format, ok := generatedPublicFormats[name]
	if !ok {
		return "", fmt.Errorf("%w %q (valid: %s)", errUnknownKeyPublicFormat, name, strings.Join(generatedPublicFormatNames(), ", "))
	}
	return format, nil
}

func generatedPublicFormatNames() []string {
	return []string{string(asym.KeyFormatOpenSSH), string(asym.KeyFormatPKIXDER), string(asym.KeyFormatPKIXPEM)}
}

func newCertKeygenCmd(lifecycle *commandio.Lifecycle) *cobra.Command {
	cmd := commandio.SensitiveBinaryOutputCommand(&cobra.Command{
		Annotations: lifecycle.FlagCompletions.Annotations(),
		Use:         "keygen",
		Short:       "Generate a certificate private key",
		Long:        certKeygenHelp(),
		Args:        cobra.NoArgs,
		RunE:        runCertKeygen,
	}, false)
	algorithms := keyAlgorithmNames()
	cmd.Flags().StringP("algorithm", "a", "ed25519", "private-key algorithm ("+strings.Join(algorithms, ", ")+")")
	cmd.Flags().StringP("public-out", "P", "", "write the corresponding public key to a file")
	cmd.Flags().String("public-format", string(asym.KeyFormatPKIXPEM), "format for --public-out ("+strings.Join(generatedPublicFormatNames(), ", ")+")")
	for _, name := range algorithms {
		if alias := keyAlgorithms[name].longName; alias != "" {
			algorithms = append(algorithms, alias)
		}
	}
	lifecycle.Settings.Register(cmd,
		settings.Rule{Name: "algorithm", Choices: algorithms},
		settings.Rule{Name: "public-format", Choices: generatedPublicFormatNames(), Applicable: func(c *cobra.Command) bool {
			return c.Flags().Changed("public-out")
		}},
	)
	lifecycle.Settings.Explicit(cmd, "public-out")
	if err := cmd.MarkFlagFilename("public-out"); err != nil {
		panic(err)
	}
	if err := flagcompletion.Register(cmd, "algorithm", completeCertKeyAlgorithms); err != nil {
		panic(err)
	}
	if err := flagcompletion.Register(cmd, "public-format", completeGeneratedPublicFormats); err != nil {
		panic(err)
	}
	cmd.ValidArgsFunction = cobra.NoFileCompletions
	return cmd
}

func completeCertKeyAlgorithms(_ *cobra.Command, _ []string, _ string) ([]string, cobra.ShellCompDirective) {
	completions := make([]string, 0, len(keyAlgorithms)*2)
	for _, name := range keyAlgorithmNames() {
		algorithm := keyAlgorithms[name]
		completions = append(completions, cobra.CompletionWithDesc(name, algorithm.description))
		if algorithm.longName != "" {
			completions = append(completions, cobra.CompletionWithDesc(algorithm.longName, algorithm.description))
		}
	}
	return completions, cobra.ShellCompDirectiveNoFileComp
}

func completeGeneratedPublicFormats(_ *cobra.Command, _ []string, _ string) ([]string, cobra.ShellCompDirective) {
	return []string{
		cobra.CompletionWithDesc(string(asym.KeyFormatOpenSSH), "OpenSSH public key"),
		cobra.CompletionWithDesc(string(asym.KeyFormatPKIXDER), "PKIX public key in binary DER"),
		cobra.CompletionWithDesc(string(asym.KeyFormatPKIXPEM), "PKIX public key in PEM"),
	}, cobra.ShellCompDirectiveNoFileComp
}

func validateCertKeygenFlags(cmd *cobra.Command) error {
	name, err := cmd.Flags().GetString("algorithm")
	if err != nil {
		return fmt.Errorf("read algorithm flag: %w", err)
	}
	if _, err := keyAlgorithmFromName(name); err != nil {
		return err
	}
	return validateKeyGenerateFlags(cmd)
}

type keyAlgorithm struct {
	asymmetric  asym.KeyAlgorithm
	longName    string
	description string
}

var keyAlgorithms = map[string]keyAlgorithm{
	"ed25519": {description: "Ed25519 signing key", asymmetric: asym.KeyAlgorithmEd25519},
	"p256":    {longName: "ecdsa-p256", description: "ECDSA key on NIST P-256", asymmetric: asym.KeyAlgorithmECDSAP256},
	"p384":    {longName: "ecdsa-p384", description: "ECDSA key on NIST P-384", asymmetric: asym.KeyAlgorithmECDSAP384},
	"rsa2048": {longName: "rsa-2048", description: "RSA key with a 2048-bit modulus", asymmetric: asym.KeyAlgorithmRSA2048},
	"rsa4096": {longName: "rsa-4096", description: "RSA key with a 4096-bit modulus", asymmetric: asym.KeyAlgorithmRSA4096},
}

func runCertKeygen(cmd *cobra.Command, _ []string) error {
	algorithmName, err := cmd.Flags().GetString("algorithm")
	if err != nil {
		return fmt.Errorf("read algorithm flag: %w", err)
	}
	algorithm, err := keyAlgorithmFromName(algorithmName)
	if err != nil {
		return err
	}

	privateKey, err := asym.GeneratePrivateKey(algorithm.asymmetric)
	if err != nil {
		return err
	}
	key, err := asym.NewKey(privateKey)
	if err != nil {
		return fmt.Errorf("validate generated private key: %w", err)
	}
	privateEncoded, err := key.Marshal(asym.KeyFormatPKCS8PEM)
	if err != nil {
		return err
	}

	publicOut, err := cmd.Flags().GetString("public-out")
	if err != nil {
		return fmt.Errorf("read public-out flag: %w", err)
	}
	var publicEncoded []byte
	if publicOut != "" {
		format, err := generatedPublicFormatFromCommand(cmd)
		if err != nil {
			return err
		}
		publicEncoded, err = key.Marshal(format)
		if err != nil {
			return fmt.Errorf("marshal generated public key: %w", err)
		}
	}

	if _, err := io.Copy(cmd.OutOrStdout(), bytes.NewReader(privateEncoded)); err != nil {
		return fmt.Errorf("write generated private key: %w", err)
	}
	if publicOut == "" {
		return nil
	}
	if err := writeGeneratedPublicKey(cmd, publicOut, publicEncoded); err != nil {
		privateOut, flagErr := cmd.Flags().GetString("output")
		if flagErr != nil {
			return errors.Join(err, fmt.Errorf("read output flag: %w", flagErr))
		}
		privateOut = commandio.NormalizeMainStreamPath(privateOut)
		if privateOut == "" {
			return fmt.Errorf("write generated public key after emitting private key: %w", err)
		}
		return fmt.Errorf("write generated public key; private key retained at %q: %w", privateOut, err)
	}
	return nil
}

type generatedPublicOutputKey struct{}

type generatedPublicOutput struct {
	private os.FileInfo
	file    *commandio.OutputFile
	openErr error
}

// Close releases the sidecar once, including when setup or the private write failed.
func (output *generatedPublicOutput) Close() error {
	if output.file == nil {
		return nil
	}
	file := output.file
	output.file = nil
	if err := file.Close(); err != nil {
		return fmt.Errorf("close --public-out %q: %w", file.Name(), err)
	}
	return nil
}

func (output *generatedPublicOutput) open(ctx context.Context, path string) error {
	file, err := commandio.OpenOutput(ctx, path, commandio.OutputOptions{})
	if err != nil {
		return fmt.Errorf("open --public-out %q: %w", path, err)
	}
	output.file = file
	if output.private != nil && os.SameFile(output.private, file.Info) {
		return fmt.Errorf("%w: --public-out %q", ErrKeyOutputCollision, path)
	}
	return nil
}

func prepareGeneratedPublicOutput(cmd *cobra.Command, private os.FileInfo) (io.Closer, error) {
	path := cmd.Flag("public-out").Value.String()
	if path == "" {
		return nil, nil //nolint:nilnil // No companion destination was selected.
	}
	output := &generatedPublicOutput{private: private}
	cmd.SetContext(context.WithValue(cmd.Context(), generatedPublicOutputKey{}, output))
	if private == nil {
		return output, nil
	}
	info, err := os.Stat(path)
	if err == nil {
		// Windows may deny a second open of an owner-only private file.
		if os.SameFile(private, info) {
			return output, fmt.Errorf("%w: --public-out %q", ErrKeyOutputCollision, path)
		}
		if !info.Mode().IsRegular() {
			// A FIFO consumer may wait for private output before opening its reader.
			return output, nil
		}
	}
	output.openErr = output.open(cmd.Context(), path)
	if errors.Is(output.openErr, ErrKeyOutputCollision) {
		return output, output.openErr
	}
	if err := context.Cause(cmd.Context()); err != nil {
		return output, fmt.Errorf("prepare --public-out %q: %w", path, err)
	}
	// Preserve the private key when an independent public destination fails to open.
	return output, nil
}

func writeGeneratedPublicKey(cmd *cobra.Command, path string, encoded []byte) (err error) {
	output, ok := cmd.Context().Value(generatedPublicOutputKey{}).(*generatedPublicOutput)
	if !ok {
		return commandio.ErrPreparedOutputUnavailable
	}
	defer func() {
		err = errors.Join(err, output.Close())
	}()
	if output.openErr != nil {
		return output.openErr
	}
	if output.file == nil {
		if err := output.open(cmd.Context(), path); err != nil {
			return err
		}
	}
	if err := output.file.BeginWrite(); err != nil {
		return err
	}
	if _, err := io.Copy(output.file, bytes.NewReader(encoded)); err != nil {
		return fmt.Errorf("write --public-out %q: %w", path, err)
	}
	return nil
}

func keyAlgorithmNames() []string {
	return slices.Sorted(maps.Keys(keyAlgorithms))
}

func keyAlgorithmFromName(name string) (keyAlgorithm, error) {
	algorithm, ok := keyAlgorithms[name]
	if ok {
		return algorithm, nil
	}
	for _, algorithm := range keyAlgorithms {
		if algorithm.longName != "" && algorithm.longName == name {
			return algorithm, nil
		}
	}
	return keyAlgorithm{}, fmt.Errorf("%w %q (short names: %s)", ErrUnknownKeyAlgorithm, name, strings.Join(keyAlgorithmNames(), ", "))
}

func certKeygenHelp() string {
	var help strings.Builder
	help.WriteString("Generate a new certificate private key. For asymmetric keys, --public-out writes " +
		"the matching public key in the selected --public-format. Short algorithm names are preferred.\n\nAlgorithms:\n")
	for _, name := range keyAlgorithmNames() {
		algorithm := keyAlgorithms[name]
		help.WriteString("  ")
		help.WriteString(name)
		help.WriteString(": ")
		help.WriteString(algorithm.description)
		if algorithm.longName != "" {
			help.WriteString(" (long: ")
			help.WriteString(algorithm.longName)
			help.WriteByte(')')
		}
		help.WriteByte('\n')
	}
	return strings.TrimSuffix(help.String(), "\n")
}

func validateKeyGenerateFlags(cmd *cobra.Command) error {
	publicOut, err := cmd.Flags().GetString("public-out")
	if err != nil {
		return fmt.Errorf("read public-out flag: %w", err)
	}
	if publicOut == "" {
		return validateMissingKeyPublicOutput(cmd)
	}
	if publicOut == "-" {
		return fmt.Errorf("%w: --public-out must name a file path, not -", errInvalidKeyGenerateFlags)
	}
	return validateKeyPublicOutput(cmd, publicOut)
}

func validateMissingKeyPublicOutput(cmd *cobra.Command) error {
	if cmd.Flags().Changed("public-out") {
		return fmt.Errorf("%w: --public-out must name a file path", errInvalidKeyGenerateFlags)
	}
	if cmd.Flags().Changed("public-format") {
		return fmt.Errorf("%w: --public-format requires --public-out", errInvalidKeyGenerateFlags)
	}
	return nil
}

func validateKeyPublicOutput(cmd *cobra.Command, publicOut string) error {
	algorithmName, err := cmd.Flags().GetString("algorithm")
	if err != nil {
		return fmt.Errorf("read algorithm flag: %w", err)
	}
	_, err = keyAlgorithmFromName(algorithmName)
	if err != nil {
		return err
	}
	if _, err := generatedPublicFormatFromCommand(cmd); err != nil {
		return err
	}

	output, err := cmd.Flags().GetString("output")
	if err != nil {
		return fmt.Errorf("read output flag: %w", err)
	}
	output = commandio.NormalizeMainStreamPath(output)
	if output != "" {
		same, err := artifact.SamePath(output, publicOut)
		if err != nil {
			return fmt.Errorf("compare private and public key outputs: %w", err)
		}
		if same {
			return fmt.Errorf("%w: --output %q and --public-out %q", ErrKeyOutputCollision, output, publicOut)
		}
	}

	info, err := os.Stat(publicOut)
	if err == nil && info.IsDir() {
		return fmt.Errorf("--public-out %q: %w", publicOut, commandio.ErrOutputIsDirectory)
	}
	if err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("inspect --public-out %q: %w", publicOut, err)
	}
	return nil
}
