package aes

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/spf13/cobra"
	commonpb "github.com/tink-crypto/tink-go/v2/proto/common_go_proto"

	"github.com/sosheskaz/swys/cmd/internal/cli/artifact"
	"github.com/sosheskaz/swys/cmd/internal/cli/commandio"
	"github.com/sosheskaz/swys/cmd/internal/cli/presentation"
	"github.com/sosheskaz/swys/internal/symkey"
	"github.com/sosheskaz/swys/internal/textdisplay"
)

const (
	keyFormatRaw   = "raw"
	inspectionJSON = "json"
)

var (
	errAESKeyFormat        = errors.New("unknown AES key format")
	errAESParameter        = errors.New("invalid Tink key parameter")
	errAESKeyID            = errors.New("invalid key ID selection")
	errAESKeySize          = errors.New("AES key must be 128 or 256 bits")
	errAESInspectionFormat = errors.New("unsupported inspection format")
)

func keyFormatNames() []string { return []string{keyFormatRaw, keyFormatTinkJSON, keyFormatTinkBinary} }

func keyFormatFlag(cmd *cobra.Command, flag string) (string, error) {
	value, err := cmd.Flags().GetString(flag)
	if err != nil {
		return "", fmt.Errorf("read %s flag: %w", flag, err)
	}
	for _, name := range keyFormatNames() {
		if value == name {
			return value, nil
		}
	}
	return "", fmt.Errorf("%w %q", errAESKeyFormat, value)
}

func readerKeyFormatFlag(cmd *cobra.Command, flag string) (string, error) {
	value, err := cmd.Flags().GetString(flag)
	if err != nil {
		return "", fmt.Errorf("read %s flag: %w", flag, err)
	}
	if value == keyFormatAuto {
		return value, nil
	}
	return keyFormatFlag(cmd, flag)
}

func detectAESKeyFormat(data []byte, format string) string {
	if format != keyFormatAuto {
		return format
	}
	if len(data) == 16 || len(data) == 32 {
		return keyFormatRaw
	}
	if trimmed := bytes.TrimLeft(data, " \t\r\n"); len(trimmed) > 0 && (trimmed[0] == '{' || trimmed[0] == '[') {
		return keyFormatTinkJSON
	}
	return keyFormatTinkBinary
}

func aesKeyInputLimit(format string) int64 {
	if format == keyFormatRaw {
		return artifact.MaxAESKeyBytes
	}
	return artifact.MaxKeyBytes
}

func readAESKeyInput(input io.Reader, format string) ([]byte, string, error) {
	data, err := artifact.Read(input, aesKeyInputLimit(format))
	if err != nil {
		return nil, "", fmt.Errorf("read AES key: %w", err)
	}
	return data, detectAESKeyFormat(data, format), nil
}

func addTinkParameterFlags(cmd *cobra.Command) {
	cmd.Flags().String("chunk-size", "1MiB", "Tink ciphertext segment size (64B through 64MiB)")
	registerAESNoFileFlagCompletion(cmd, "chunk-size")
	cmd.Flags().String("hkdf-hash", "sha256", "Tink HKDF hash (sha256 or sha512)")
	cmd.Flags().Int("derived-key-bits", 0, "Tink derived AES key bits (128 or 256; default matches input key)")
	registerAESValueCompletion(cmd, "hkdf-hash", func() []string { return []string{"sha256", "sha512"} })
	registerAESValueCompletion(cmd, "derived-key-bits", func() []string { return []string{"128", "256"} })
}

func tinkParamsFromCommand(cmd *cobra.Command, target string, bits int) (symkey.Parameters, error) {
	if target == keyFormatRaw {
		for _, name := range []string{"chunk-size", "hkdf-hash", "derived-key-bits"} {
			if cmd.Flags().Changed(name) {
				return symkey.Parameters{}, fmt.Errorf("%w: --%s requires a Tink key output", errAESParameter, name)
			}
		}
		return symkey.Parameters{}, nil
	}
	chunk, err := cmd.Flags().GetString("chunk-size")
	if err != nil {
		return symkey.Parameters{}, fmt.Errorf("read chunk-size flag: %w", err)
	}
	segment, err := parseAESChunkSize(chunk)
	if err != nil {
		return symkey.Parameters{}, err
	}
	if segment < 64 || segment > symkey.MaxSegmentSize {
		return symkey.Parameters{}, fmt.Errorf("%w: chunk-size %q must be 64B through 64MiB", errAESParameter, chunk)
	}
	hashName, err := cmd.Flags().GetString("hkdf-hash")
	if err != nil {
		return symkey.Parameters{}, fmt.Errorf("read hkdf-hash flag: %w", err)
	}
	hash, err := parseTinkHash(hashName)
	if err != nil {
		return symkey.Parameters{}, err
	}
	derived, err := cmd.Flags().GetInt("derived-key-bits")
	if err != nil {
		return symkey.Parameters{}, fmt.Errorf("read derived-key-bits flag: %w", err)
	}
	if derived == 0 {
		derived = bits
	}
	if err := validateTinkDerived(derived, bits, segment); err != nil {
		return symkey.Parameters{}, err
	}
	return symkey.Parameters{SegmentSize: segment, Hash: hash, DerivedKeyBits: derived}, nil
}

func validateTinkDerived(derived, bits int, segment uint32) error {
	if derived != 128 && derived != 256 || derived > bits {
		return fmt.Errorf("%w: derived-key-bits %d must be 128 or 256 and cannot exceed the %d-bit input key", errAESParameter, derived, bits)
	}
	if uint64(segment) <= uint64(derived/8+24) { //nolint:gosec // derived is checked before conversion
		return fmt.Errorf("%w: chunk-size %dB must exceed %dB for a %d-bit derived key", errAESParameter, segment, derived/8+24, derived)
	}
	return nil
}

func parseTinkHash(name string) (commonpb.HashType, error) {
	switch name {
	case "sha256":
		return commonpb.HashType_SHA256, nil
	case "sha512":
		return commonpb.HashType_SHA512, nil
	default:
		return 0, fmt.Errorf("%w: unsupported HKDF hash %q", errAESParameter, name)
	}
}

func prepareAESKeygenOutput(cmd *cobra.Command, _ io.Reader) ([]byte, error) {
	bits, err := cmd.Flags().GetInt("bits")
	if err != nil {
		return nil, fmt.Errorf("read bits flag: %w", err)
	}
	format, err := keyFormatFlag(cmd, keyFormatFlagName)
	if err != nil {
		return nil, err
	}
	var raw bytes.Buffer
	if err := generateAESKey(bits, &raw); err != nil {
		return nil, err
	}
	if format == keyFormatRaw {
		return raw.Bytes(), nil
	}
	params, err := tinkParamsFromCommand(cmd, format, bits)
	if err != nil {
		return nil, err
	}
	handle, err := symkey.New(raw.Bytes(), params)
	if err != nil {
		return nil, err
	}
	return symkey.Write(handle, format)
}

func newAESKeyConvertCmd(lifecycle *commandio.Lifecycle) *cobra.Command {
	cmd := commandio.SensitiveBinaryOutputCommand(&cobra.Command{
		Annotations: lifecycle.FlagCompletions.Annotations(),
		Use:         commandKeyConvert, Short: "Convert raw AES keys and cleartext Tink keysets", Args: cobra.NoArgs,
		RunE: writePreparedAESKey,
	}, true)
	cmd.Flags().String("from", keyFormatAuto, "source key format (auto, raw, tink-json, tink-binary)")
	cmd.Flags().String("to", "", "target key format (raw, tink-json, tink-binary)")
	cmd.Flags().String("key-id", "", "decimal Tink key ID for raw export")
	registerAESNoFileFlagCompletion(cmd, "key-id")
	addTinkParameterFlags(cmd)
	if err := cmd.MarkFlagRequired("to"); err != nil {
		panic(err)
	}
	registerAESValueCompletion(cmd, "from", func() []string { return append([]string{keyFormatAuto}, keyFormatNames()...) })
	registerAESValueCompletion(cmd, "to", keyFormatNames)
	cmd.ValidArgsFunction = cobra.NoFileCompletions
	return cmd
}

func validateAESKeyConvertFlags(cmd *cobra.Command) error {
	from, err := readerKeyFormatFlag(cmd, "from")
	if err != nil {
		return err
	}
	to, err := keyFormatFlag(cmd, "to")
	if err != nil {
		return err
	}
	if err := validateAESKeyConvertSourceFlags(cmd, from, to); err != nil {
		return err
	}
	if from == keyFormatRaw {
		_, err = tinkParamsFromCommand(cmd, to, 256)
		if err != nil {
			return err
		}
	}
	if from == keyFormatAuto && to == keyFormatRaw {
		_, err = tinkParamsFromCommand(cmd, to, 256)
		return err
	}
	return nil
}

func prepareAESKeyConversion(cmd *cobra.Command, input io.Reader) ([]byte, error) {
	from, err := readerKeyFormatFlag(cmd, "from")
	if err != nil {
		return nil, err
	}
	to, err := keyFormatFlag(cmd, "to")
	if err != nil {
		return nil, err
	}
	data, from, err := readAESKeyInput(input, from)
	if err != nil {
		return nil, err
	}
	if err := validateAESKeyConvertSourceFlags(cmd, from, to); err != nil {
		return nil, err
	}
	if from == keyFormatRaw {
		return convertRawAESKey(cmd, data, to)
	}
	handle, err := symkey.Read(data, from)
	if err != nil {
		return nil, err
	}
	if to != keyFormatRaw {
		return symkey.Write(handle, to)
	}
	var selected *uint32
	if cmd.Flags().Changed("key-id") {
		idText, err := cmd.Flags().GetString("key-id")
		if err != nil {
			return nil, fmt.Errorf("read key-id flag: %w", err)
		}
		id, err := strconv.ParseUint(idText, 10, 32)
		if err != nil {
			return nil, fmt.Errorf("invalid decimal key ID %q: %w", idText, err)
		}
		value := uint32(id)
		selected = &value
	}
	return symkey.Raw(handle, selected)
}

func validateAESKeyConvertSourceFlags(cmd *cobra.Command, from, to string) error {
	if cmd.Flags().Changed("key-id") && (from == keyFormatRaw || to != keyFormatRaw) {
		return fmt.Errorf("%w: --key-id requires Tink source and raw target", errAESKeyID)
	}
	if from == keyFormatAuto {
		return nil
	}
	if from != keyFormatRaw {
		for _, name := range []string{"chunk-size", "hkdf-hash", "derived-key-bits"} {
			if cmd.Flags().Changed(name) {
				return fmt.Errorf("%w: --%s applies only to raw key imports", errAESParameter, name)
			}
		}
	}
	return nil
}

func convertRawAESKey(cmd *cobra.Command, data []byte, to string) ([]byte, error) {
	if len(data) != 16 && len(data) != 32 {
		return nil, errAESKeySize
	}
	if to == keyFormatRaw {
		return data, nil
	}
	params, err := tinkParamsFromCommand(cmd, to, len(data)*8)
	if err != nil {
		return nil, err
	}
	handle, err := symkey.New(data, params)
	if err != nil {
		return nil, err
	}
	return symkey.Write(handle, to)
}

func writePreparedAESKey(cmd *cobra.Command, _ []string) error {
	prepared, output, err := commandio.TakePrepared(cmd)
	if err != nil {
		return err
	}
	n, err := output.Write(prepared)
	if err != nil {
		return fmt.Errorf("write AES key output: %w", err)
	}
	if n != len(prepared) {
		return fmt.Errorf("write AES key output: %w", io.ErrShortWrite)
	}
	return nil
}

func inspectionFormats() []string { return []string{"text", "plain", inspectionJSON} }

func newAESKeyInspectCmd(lifecycle *commandio.Lifecycle) *cobra.Command {
	cmd := commandio.EncodedInputCommand(commandio.StructuredOutputCommand(&cobra.Command{
		Annotations: lifecycle.FlagCompletions.Annotations(),
		Use:         "key-inspect", Short: "Inspect AES key metadata without revealing key material", Args: cobra.NoArgs,
		RunE: writePreparedAESKey,
	}, inspectionFormats))
	commandio.AddOutputEncodingFlag(cmd)
	cmd.Flags().String(keyFormatFlagName, keyFormatAuto, "key format (auto, raw, tink-json, tink-binary)")
	registerAESValueCompletion(cmd, keyFormatFlagName, func() []string { return append([]string{keyFormatAuto}, keyFormatNames()...) })
	cmd.ValidArgsFunction = cobra.NoFileCompletions
	return cmd
}

func validateAESKeyInspectFlags(cmd *cobra.Command) error {
	if _, err := readerKeyFormatFlag(cmd, keyFormatFlagName); err != nil {
		return err
	}
	format, err := cmd.Flags().GetString("format")
	if err != nil {
		return fmt.Errorf("read format flag: %w", err)
	}
	if format != "text" && format != "plain" && format != inspectionJSON {
		return fmt.Errorf("%w %q", errAESInspectionFormat, format)
	}
	return nil
}

func prepareAESKeyInspection(cmd *cobra.Command, input io.Reader) ([]byte, error) {
	keyFormat, err := readerKeyFormatFlag(cmd, keyFormatFlagName)
	if err != nil {
		return nil, err
	}
	data, keyFormat, err := readAESKeyInput(input, keyFormat)
	if err != nil {
		return nil, err
	}
	var info symkey.Info
	if keyFormat == keyFormatRaw {
		if len(data) != 16 && len(data) != 32 {
			return nil, errAESKeySize
		}
		info.Keys = []symkey.KeyInfo{{KeyBits: len(data) * 8}}
	} else {
		handle, err := symkey.Read(data, keyFormat)
		if err != nil {
			return nil, err
		}
		info, err = symkey.Inspect(handle)
		if err != nil {
			return nil, err
		}
	}
	format, err := cmd.Flags().GetString("format")
	if err != nil {
		return nil, fmt.Errorf("read format flag: %w", err)
	}
	if format == inspectionJSON {
		encoded, err := json.MarshalIndent(info, "", "  ")
		if err != nil {
			return nil, fmt.Errorf("format AES key metadata: %w", err)
		}
		return encoded, nil
	}
	var output strings.Builder
	printer := textdisplay.New(&output, presentation.Output(cmd))
	printer.Heading("AES Key Metadata")
	if keyFormat == keyFormatRaw {
		printer.Fields([]textdisplay.Field{{Label: "Format", Value: "raw"}, {Label: "Bits", Value: strconv.Itoa(info.Keys[0].KeyBits)}})
	} else {
		printer.Fields([]textdisplay.Field{{Label: "Format", Value: keyFormat}, {Label: "Primary key ID", Value: strconv.FormatUint(uint64(info.PrimaryKeyID), 10)}})
		for _, key := range info.Keys {
			printer.Section(fmt.Sprintf("Key %d", key.ID))
			printer.Fields([]textdisplay.Field{
				{Label: "Status", Value: key.Status},
				{Label: "Bits", Value: strconv.Itoa(key.KeyBits)},
				{Label: "Derived Bits", Value: strconv.Itoa(key.DerivedKeyBits)},
				{Label: "HKDF", Value: key.Hash},
				{Label: "Segment Bytes", Value: strconv.FormatUint(uint64(key.SegmentSize), 10)},
			})
		}
	}
	return []byte(output.String()), printer.Err()
}
