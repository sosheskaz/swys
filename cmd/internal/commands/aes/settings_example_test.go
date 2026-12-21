package aes_test

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/ProtonMail/go-crypto/openpgp/packet"
	"github.com/stretchr/testify/require"

	rootcmd "github.com/sosheskaz/swys/cmd"
	"github.com/sosheskaz/swys/cmd/internal/testcmd"
)

func TestExampleAESConfiguredTinkStream(t *testing.T) {
	t.Parallel()
	path := aesConfigFile(t, `
[aes.keygen]
bits = 128

[aes.encrypt]
wire-format = "tink"
hkdf-hash = "sha512"
chunk-size = "4KiB"
`)
	key := filepath.Join(t.TempDir(), "stream.key")
	_, err := runConfiguredAES(t, path, nil, "keygen", "--output", key)
	require.NoError(t, err)
	info, err := os.Stat(key)
	require.NoError(t, err)
	require.Equal(t, int64(16), info.Size())

	ciphertext, err := runConfiguredAES(t, path, nil, "enc", "--key", key, "message")
	require.NoError(t, err)
	// Read with explicit parameters to verify each configured value on the wire.
	plaintext, err := runConfiguredAES(t, path, ciphertext, "decrypt", "--key", key,
		"--wire-format", "tink", "--hkdf-hash", "sha512", "--chunk-size", "4KiB")
	require.NoError(t, err)
	require.Equal(t, "message", string(plaintext))
}

func TestAESConfiguredTinkChunksRespectOpenPGPSelection(t *testing.T) {
	t.Parallel()
	path := aesConfigFile(t, `
[aes.encrypt]
wire-format = "tink"
key-format = "tink-json"
hkdf-hash = "sha512"
chunk-size = "8MiB"
`)
	_, err := executeRoot(t, "--config", path, "config", "validate")
	require.NoError(t, err)
	key, id := configuredKeyset(t)

	t.Run("password", func(t *testing.T) {
		t.Parallel()
		args := []string{"encrypt", "--password-command", printLinesCommand("fixture"), "payload"}
		wire, err := runConfiguredAES(t, path, nil, append(args, cheapKDF...)...)
		require.NoError(t, err)
		require.Equal(t, []byte{1, 1, 3}, passwordWrapperBody(t, wire)[22:25])
	})
	t.Run("key ID", func(t *testing.T) {
		t.Parallel()
		wire, err := runConfiguredAES(t, path, nil, "encrypt", "--key", key, "--key-id", id, "payload")
		require.NoError(t, err)
		checkOpenPGPChunk(t, wire, 1<<20)
	})
	t.Run("explicit wire format", func(t *testing.T) {
		t.Parallel()
		args := []string{"encrypt", "--key-base64", "AAAAAAAAAAAAAAAAAAAAAA==", "--wire-format", "openpgp", "payload"}
		wire, err := runConfiguredAES(t, path, nil, args...)
		require.NoError(t, err)
		checkOpenPGPChunk(t, wire, 1<<20)
		_, err = runConfiguredAES(t, path, nil, append(args, "--chunk-size", "8MiB")...)
		require.ErrorContains(t, err, "OpenPGP chunk size")
		require.ErrorContains(t, err, `"8MiB"`)
	})
}

func TestAESExplicitTinkUsesCompatibleChunkDefault(t *testing.T) {
	t.Parallel()
	path := aesConfigFile(t, `
[aes.encrypt]
wire-format = "openpgp"
chunk-size = "4KiB"
`)
	const key = "AAAAAAAAAAAAAAAAAAAAAA=="
	// Cross a segment boundary so a mismatched segment size cannot go unnoticed.
	message := bytes.Repeat([]byte("x"), 8192)
	wire, err := runConfiguredAES(t, path, message, "encrypt", "--key-base64", key, "--wire-format", "tink")
	require.NoError(t, err)
	plain, err := runConfiguredAES(t, path, wire, "decrypt", "--key-base64", key, "--wire-format", "tink", "--chunk-size", "4KiB")
	require.NoError(t, err)
	require.Equal(t, message, plain)
}

func TestAESChunkSizeDiagnostics(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, config string
		args         []string
	}{
		{"validate", `aes.encrypt.chunk-size = "8MiB"`, []string{"config", "validate"}},
		{"set", `aes.encrypt.chunk-size = "4MiB"`, []string{"config", "set", "aes.encrypt.chunk-size", "8MiB"}},
		{"command", `aes.encrypt.chunk-size = "8MiB"`, []string{"aes", "encrypt", "--key-base64", "AAAAAAAAAAAAAAAAAAAAAA==", "payload"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			path := aesConfigFile(t, tc.config)
			_, err := executeRoot(t, append([]string{"--config", path}, tc.args...)...)
			require.ErrorContains(t, err, `"8MiB"`)
			require.ErrorContains(t, err, "64B through 4MiB")
		})
	}

	path := aesConfigFile(t, `aes.encrypt.wire-format = "tink"`)
	_, err := executeRoot(t, "--config", path, "config", "set", "aes.encrypt.chunk-size", "128MiB")
	require.ErrorContains(t, err, `"128MiB"`)
	require.ErrorContains(t, err, "64B through 64MiB")
}

func TestAESKeyIDOverridesConfiguredRawFormat(t *testing.T) {
	t.Parallel()
	path := aesConfigFile(t, `
[aes.encrypt]
wire-format = "tink"
chunk-size = "4KiB"
key-format = "raw"

[aes.decrypt]
wire-format = "tink"
key-format = "raw"

[aes.key-convert]
from = "raw"
`)
	key, id := configuredKeyset(t)
	_, err := executeRoot(t, "--config", path, "config", "validate")
	require.NoError(t, err)
	t.Run("key export", func(t *testing.T) {
		t.Parallel()
		raw, err := runConfiguredAES(t, path, nil, "key-convert", "--input", key, "--key-id", id, "--to", "raw")
		require.NoError(t, err)
		require.Len(t, raw, 32)
	})
	t.Run("encrypt", func(t *testing.T) {
		t.Parallel()
		args := []string{"encrypt", "--key", key, "--key-id", id, "payload"}
		wire, err := runConfiguredAES(t, path, nil, args...)
		require.NoError(t, err)
		checkOpenPGPChunk(t, wire, 4<<10)
		_, err = runConfiguredAES(t, path, nil, append(args, "--key-format", "raw")...)
		require.ErrorContains(t, err, "--key-id requires a Tink keyset")
	})
	t.Run("decrypt", func(t *testing.T) {
		t.Parallel()
		wire, err := executeRoot(t, "aes", "encrypt", "--key", key, "--key-id", id, "payload")
		require.NoError(t, err)
		plain, err := runConfiguredAES(t, path, []byte(wire), "decrypt", "--key", key, "--key-id", id)
		require.NoError(t, err)
		require.Equal(t, "payload", string(plain))
	})
}

func configuredKeyset(t *testing.T) (string, string) {
	t.Helper()
	key := filepath.Join(t.TempDir(), "stream.json")
	_, err := executeRoot(t, "aes", "keygen", "--key-format", "tink-json", "--output", key)
	require.NoError(t, err)
	report, err := executeRoot(t, "aes", "key-inspect", "--input", key, "--format", "json")
	require.NoError(t, err)
	var info struct {
		PrimaryKeyID uint32 `json:"primary_key_id"`
	}
	require.NoError(t, json.Unmarshal([]byte(report), &info))
	return key, strconv.FormatUint(uint64(info.PrimaryKeyID), 10)
}

func checkOpenPGPChunk(t *testing.T, wire []byte, size int) {
	t.Helper()
	value, err := packet.Read(bytes.NewReader(wire))
	require.NoError(t, err)
	encrypted, ok := value.(*packet.SymmetricallyEncrypted)
	require.True(t, ok, "expected an OpenPGP encrypted packet, got %T", value)
	require.Equal(t, size, 1<<(encrypted.ChunkSizeByte+6))
}

func TestAESPasswordCostsRejectConfig(t *testing.T) {
	t.Parallel()
	for _, setting := range []string{`kdf-memory = "32KiB"`, "kdf-passes = 1", "kdf-parallelism = 1"} {
		t.Run(setting, func(t *testing.T) {
			t.Parallel()
			path := aesConfigFile(t, "[aes.encrypt]\n"+setting+"\n")
			_, err := executeRoot(t, "--config", path, "config", "validate")
			require.ErrorContains(t, err, "unknown key")
		})
	}
}

func TestAESPasswordCostsIgnoreEnvironment(t *testing.T) {
	t.Setenv("SWYS_TEST_AES_PASSWORD", "fixture password")
	t.Setenv("SWYS_GLOBAL_STYLE", "plain")
	t.Setenv("SWYS_AES_ENCRYPT_KDF_MEMORY", "8KiB")
	t.Setenv("SWYS_AES_ENCRYPT_KDF_PASSES", "1")
	t.Setenv("SWYS_AES_ENCRYPT_KDF_PARALLELISM", "1")
	path := aesConfigFile(t, "")
	wire, _, err := testcmd.RunStreams(t, rootcmd.NewCommand(), nil, "--config", path, "aes", "encrypt",
		"--password-env", "SWYS_TEST_AES_PASSWORD", "--encoding", "raw", "--input-encoding", "raw", "--chunk-size", "1MiB", "payload")
	require.NoError(t, err)
	require.Equal(t, []byte{3, 4, 16}, passwordWrapperBody(t, wire)[22:25], "default Argon2id passes, lanes and memory exponent")
}

func TestAESExplicitCostsCheckedBeforePasswordAndOutput(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	marker := filepath.Join(dir, "invoked")
	output := filepath.Join(dir, "cipher")
	require.NoError(t, os.WriteFile(output, []byte("original"), 0o600))
	_, err := executeRoot(t, "aes", "encrypt", "--password-command", touchThenPrintCommand(marker, "fixture"),
		"--kdf-memory", "8KiB", "--kdf-parallelism", "2", "--output", output, "payload")
	require.ErrorContains(t, err, "8 KiB per lane")
	require.NoFileExists(t, marker)
	got, err := os.ReadFile(output)
	require.NoError(t, err)
	require.Equal(t, "original", string(got))
}

func TestAESConfiguredStreamDefaultsRespectKeysetParameters(t *testing.T) {
	t.Parallel()
	path := aesConfigFile(t, `
[aes.keygen]
key-format = "tink-json"
chunk-size = "2KiB"

[aes.encrypt]
wire-format = "tink"
chunk-size = "4KiB"

[aes.decrypt]
wire-format = "tink"
hkdf-hash = "sha512"
`)
	key := filepath.Join(t.TempDir(), "stream.json")
	_, err := runConfiguredAES(t, path, nil, "keygen", "--output", key)
	require.NoError(t, err)
	ciphertext, err := runConfiguredAES(t, path, nil, "encrypt", "--key", key, "message")
	require.NoError(t, err)
	plaintext, err := runConfiguredAES(t, path, ciphertext, "decrypt", "--key", key)
	require.NoError(t, err)
	require.Equal(t, "message", string(plaintext))
	_, err = runConfiguredAES(t, path, nil, "encrypt", "--key", key, "--chunk-size", "4KiB", "message")
	require.ErrorContains(t, err, "chunk-size")
	require.ErrorContains(t, err, `"4KiB"`)
}

func aesConfigFile(t *testing.T, contents string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.toml")
	require.NoError(t, os.WriteFile(path, []byte(contents), 0o600))
	return path
}

func runConfiguredAES(t *testing.T, path string, input []byte, args ...string) ([]byte, error) {
	t.Helper()
	args = append([]string{"--config", path, "aes"}, args...)
	stdout, stderr, err := testcmd.RunStreams(t, rootcmd.NewCommandWithoutConfig(), bytes.NewReader(input), args...)
	require.Empty(t, stderr)
	return stdout, err
}
