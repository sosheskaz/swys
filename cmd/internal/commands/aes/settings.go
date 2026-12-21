package aes

import (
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
			return errAESParameter
		}
		return nil
	})

	formats := append([]string{keyFormatAuto}, keyFormatNames()...)
	manager.Register(convert, settings.Rule{Name: "from", Choices: formats})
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
			// Passwords and explicit key IDs select OpenPGP.
			return !passwordSelected(c) && !c.Flags().Changed("key-id")
		}},
		settings.Rule{Name: keyFormatFlagName, Choices: append([]string{keyFormatAuto}, keyFormatNames()...), Applicable: func(c *cobra.Command) bool {
			return c.Flags().Changed(keyFlagName)
		}},
	)
	registerSegmentSettings(lifecycle, cmd, chunkApplicable, rawTinkOperation)
	if cmd.Name() == commandDecrypt {
		return
	}
	manager.Register(cmd,
		settings.Rule{Name: kdfMemoryFlag, Applicable: passwordSelected},
		settings.Rule{Name: kdfPassesFlag, Integer: true, Applicable: passwordSelected},
		settings.Rule{Name: kdfParallelismFlag, Integer: true, Applicable: passwordSelected},
	)
	manager.Check(cmd, func(get func(string) string) error {
		return validateChunkSize(get("wire-format"), get(flagChunkSize))
	})
	manager.Check(cmd, func(get func(string) string) error {
		_, err := parsePasswordParameters(get(kdfMemoryFlag), get(kdfPassesFlag), get(kdfParallelismFlag))
		return err
	})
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
		settings.Rule{Name: flagChunkSize, Applicable: chunk, Validate: func(value string) error {
			_, err := parseAESChunkSize(value)
			return err
		}},
		settings.Rule{Name: flagHKDFHash, Choices: []string{hashSHA256, hashSHA512}, Applicable: tink},
		settings.Rule{Name: flagDerivedBits, Choices: []string{"0", "128", "256"}, Builtin: "matches input key size", Applicable: tink},
	)
}
