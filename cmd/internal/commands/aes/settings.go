package aes

import (
	"fmt"

	"github.com/spf13/cobra"

	"github.com/sosheskaz/swys/cmd/internal/cli/commandio"
	"github.com/sosheskaz/swys/cmd/internal/cli/settings"
)

func registerKeySettings(lifecycle *commandio.Lifecycle, keygen, convert, inspect *cobra.Command) {
	manager := lifecycle.Settings
	manager.Register(keygen,
		settings.Rule{Name: "bits", Choices: []string{"128", "256"}},
		settings.Rule{Name: keyFormatFlagName, Choices: keyFormatNames()},
	)
	registerSegmentSettings(lifecycle, keygen, tinkKeyOutput, tinkKeyOutput)
	manager.Check(keygen, func(get func(string) string) error {
		if get(keyFormatFlagName) != keyFormatRaw && get("bits") == "128" && get(flagDerivedBits) == "256" {
			return fmt.Errorf("%w: derived-key-bits 256 exceeds 128-bit input key", errAESParameter)
		}
		return nil
	})

	formats := append([]string{keyFormatAuto}, keyFormatNames()...)
	manager.Register(convert, settings.Rule{Name: "from", Choices: formats, Accept: acceptKeyFormat})
	manager.Explicit(convert, "to", "key-id")
	registerSegmentSettings(lifecycle, convert, rawKeyImport, rawKeyImport)
	manager.Register(inspect,
		settings.Rule{Name: keyFormatFlagName, Choices: formats},
		settings.Rule{Name: "format", Choices: inspectionFormats()},
	)
}

func tinkKeyOutput(cmd *cobra.Command) bool {
	return cmd.Flag(keyFormatFlagName).Value.String() != keyFormatRaw
}

func rawKeyImport(cmd *cobra.Command) bool {
	from := cmd.Flag("from").Value.String()
	return cmd.Flag("to").Value.String() != keyFormatRaw && (from == keyFormatRaw || from == keyFormatAuto)
}

func registerOperationSettings(lifecycle *commandio.Lifecycle, cmd *cobra.Command) {
	manager := lifecycle.Settings
	manager.Explicit(cmd, keyFlagName, keyBase64FlagName, "key-id", flagAAD)
	manager.Explicit(cmd, passwordSources...)
	manager.Register(cmd,
		settings.Rule{Name: "wire-format", Choices: []string{wireOpenPGP, wireTink}, Applicable: func(c *cobra.Command) bool {
			return !requiresOpenPGP(c)
		}},
		settings.Rule{
			Name: keyFormatFlagName, Choices: append([]string{keyFormatAuto}, keyFormatNames()...),
			Accept: acceptKeyFormat, Applicable: func(c *cobra.Command) bool { return c.Flags().Changed(keyFlagName) },
		},
	)
	registerSegmentSettings(lifecycle, cmd, chunkApplicable, rawTinkOperation)
	if cmd.Name() == commandDecrypt {
		return
	}
	manager.Explicit(cmd, kdfMemoryFlag, kdfPassesFlag, kdfParallelismFlag)
	manager.Check(cmd, func(get func(string) string) error {
		return validateChunkSize(get("wire-format"), get(flagChunkSize))
	})
}

func requiresOpenPGP(cmd *cobra.Command) bool {
	return passwordSelected(cmd) || cmd.Flags().Changed("key-id")
}

func acceptKeyFormat(cmd *cobra.Command, format string) bool {
	// A key ID always refers to a keyset. Let auto-detection choose its container.
	return format != keyFormatRaw || !cmd.Flags().Changed("key-id")
}

func acceptChunkSize(cmd *cobra.Command, value string) bool {
	// A CLI selection can switch away from configured Tink. Keep a compatible
	// chunk, but let OpenPGP use its own default for a Tink-only segment size.
	wire := cmd.Flag("wire-format")
	if wire != nil && wire.Value.String() == wireOpenPGP && (wire.Changed || requiresOpenPGP(cmd)) {
		return validateChunkSize(wireOpenPGP, value) == nil
	}
	return true
}

func rawTinkOperation(cmd *cobra.Command) bool {
	if cmd.Flag("wire-format").Value.String() != wireTink {
		return false
	}
	// Auto-detected keysets supply their own parameters. Only explicitly
	// changed flags restrict which keyset entries are eligible.
	format := cmd.Flag(keyFormatFlagName).Value.String()
	return format == keyFormatAuto || format == keyFormatRaw
}

func chunkApplicable(cmd *cobra.Command) bool {
	if cmd.Flag("wire-format").Value.String() == wireOpenPGP {
		return cmd.Name() != commandDecrypt
	}
	return rawTinkOperation(cmd)
}

func registerSegmentSettings(lifecycle *commandio.Lifecycle, cmd *cobra.Command, chunk, tink func(*cobra.Command) bool) {
	lifecycle.Settings.Register(cmd,
		settings.Rule{Name: flagChunkSize, Applicable: chunk, Accept: acceptChunkSize, Validate: func(value string) error {
			_, err := parseAESChunkSize(value)
			return err
		}},
		settings.Rule{Name: flagHKDFHash, Choices: []string{hashSHA256, hashSHA512}, Applicable: tink},
		settings.Rule{Name: flagDerivedBits, Choices: []string{"0", "128", "256"}, Builtin: "matches input key size", Applicable: tink},
	)
}
