package aes_test

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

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

func TestAESPasswordSettingsApplyOnlyToPasswordEncryption(t *testing.T) {
	t.Setenv("SWYS_TEST_AES_PASSWORD", "fixture password")
	path := aesConfigFile(t, `
[aes.encrypt]
wire-format = "tink"
key-format = "tink-json"
hkdf-hash = "sha512"
kdf-memory = "8KiB"
kdf-passes = 2
kdf-parallelism = 1
`)
	ciphertext, err := runConfiguredAES(t, path, nil, "encrypt", "--password-env", "SWYS_TEST_AES_PASSWORD", "payload")
	require.NoError(t, err)
	require.Equal(t, []byte{2, 1, 3}, passwordWrapperBody(t, ciphertext)[22:25], "configured Argon2id passes, lanes and memory exponent")

	_, err = runConfiguredAES(t, path, nil, "encrypt", "--key-base64", "AAAAAAAAAAAAAAAAAAAAAA==", "--wire-format", "openpgp", "payload")
	require.NoError(t, err)
}

func TestAESConfiguredCostsCheckedBeforePasswordAndOutput(t *testing.T) {
	t.Parallel()
	path := aesConfigFile(t, `
[aes.encrypt]
kdf-memory = "8KiB"
kdf-parallelism = 2
`)
	_, err := executeRoot(t, "--config", path, "config", "validate")
	require.ErrorContains(t, err, "8 KiB per lane")
	dir := t.TempDir()
	marker := filepath.Join(dir, "invoked")
	output := filepath.Join(dir, "cipher")
	require.NoError(t, os.WriteFile(output, []byte("original"), 0o600))
	_, err = runConfiguredAES(t, path, nil, "encrypt", "--password-command", touchThenPrintCommand(marker, "fixture"), "--output", output, "payload")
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
