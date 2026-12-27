package cmd_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sosheskaz/swys/cmd"
	"github.com/sosheskaz/swys/cmd/internal/testcmd"
)

func TestAmbientDefaults(t *testing.T) {
	file := filepath.Join(t.TempDir(), "config.toml")
	t.Setenv("SWYS_CONFIG", file)
	t.Setenv("SWYS_GLOBAL_STYLE", "plain")
	t.Setenv("SWYS_NETWORK_TIMEOUT", "30s")
	t.Setenv("SWYS_HTTP_TIMEOUT", "45s")
	t.Setenv("SWYS_HASH_SHA256_ENCODING", "raw")
	t.Setenv("SWYS_HASH_SHA256_INPUT_ENCODING", "raw")
	run := func(args ...string) []byte {
		t.Helper()
		out, stderr, err := testcmd.RunStreams(t, cmd.NewCommand(), bytes.NewReader(nil), args...)
		require.NoError(t, err)
		require.Empty(t, stderr)
		return out
	}

	run("config", "set", "http.timeout", "2m")
	report := string(run("config", "get", "http.timeout", "--explain"))
	for _, item := range []string{"SWYS_HTTP_TIMEOUT", "45s", "SWYS_NETWORK_TIMEOUT", "30s", "2m"} {
		require.Contains(t, report, item)
	}
	out, _, err := testcmd.RunStreams(t, cmd.NewCommandWithoutConfig(), nil, "--config", file, "config", "get", "http.timeout")
	require.NoError(t, err)
	require.Equal(t, "2m\n", string(out))

	digest := sha256.Sum256(nil)
	require.Equal(t, digest[:], run("hash", "sha256"))
	t.Setenv("SWYS_CONFIG", "")
	_, _, err = testcmd.RunStreams(t, cmd.NewCommand(), nil, "config", "path")
	require.ErrorContains(t, err, "SWYS_CONFIG")
	require.Equal(t, file+"\n", string(run("--config", file, "config", "path")))
	require.Equal(t, digest[:], run("--no-config", "hash", "sha256", "--encoding", "raw"))
	_, _, err = testcmd.RunStreams(t, cmd.NewCommand(), nil, "--config=", "config", "path")
	require.ErrorContains(t, err, "--config")
}

func TestConfigurationValidationScope(t *testing.T) {
	t.Parallel()
	file := filepath.Join(t.TempDir(), "config.toml")
	run := func(args ...string) error {
		t.Helper()
		_, _, err := testcmd.RunStreams(t, cmd.NewCommandWithoutConfig(), bytes.NewReader(nil), append([]string{"--config", file}, args...)...)
		return err
	}
	for _, data := range []string{"[broken", "http.unknown=true", "http.timeout=30"} {
		require.NoError(t, os.WriteFile(file, []byte(data), 0o600))
		require.ErrorContains(t, run("hash", "sha256"), "invalid configuration")
		require.NoError(t, run("hash", "sha256", "--help"))
		require.NoError(t, run("config", "path"))
	}
	require.NoError(t, os.WriteFile(file, []byte("http.timeout='bad-duration'"), 0o600))
	require.NoError(t, run("hash", "sha256"))
	require.ErrorContains(t, run("config", "validate"), "http.timeout")
}

func TestGlobalFormatPrecedence(t *testing.T) {
	file := filepath.Join(t.TempDir(), "config.toml")
	require.NoError(t, os.WriteFile(file, []byte("global.format='text'\ndns.format='plain'\n"), 0o600))
	t.Setenv("SWYS_CONFIG", file)
	t.Setenv("SWYS_GLOBAL_FORMAT", "json")
	t.Setenv("SWYS_DNS_FORMAT", "text")
	run := func(args ...string) string {
		t.Helper()
		out, _, err := testcmd.RunStreams(t, cmd.NewCommand(), nil, args...)
		require.NoError(t, err)
		return string(out)
	}
	require.Equal(t, "text\n", run("config", "get", "dns.format"))
	require.NoError(t, os.Unsetenv("SWYS_DNS_FORMAT"))
	require.Equal(t, "json\n", run("config", "get", "dns.format"))
	require.Contains(t, run("config", "get", "dns.format", "--explain"), "SWYS_GLOBAL_FORMAT")
	t.Setenv("SWYS_CERT_INSPECT_FORMAT", "")
	require.NoError(t, os.Unsetenv("SWYS_CERT_INSPECT_FORMAT"))
	t.Setenv("SWYS_GLOBAL_FORMAT", "pem")
	_, _, err := testcmd.RunStreams(t, cmd.NewCommand(), nil, "config", "get", "cert.inspect.format")
	require.ErrorContains(t, err, "SWYS_GLOBAL_FORMAT")
}

func TestExampleGlobalEncodings(t *testing.T) {
	t.Parallel()
	file := filepath.Join(t.TempDir(), "config.toml")
	require.NoError(t, os.WriteFile(file, []byte(`[global]
input-encoding = "hex"
encoding = "base64"
`), 0o600))
	run := func(args ...string) []byte {
		t.Helper()
		output, _, err := testcmd.RunStreams(t, cmd.NewCommandWithoutConfig(), bytes.NewBufferString("6869"), append([]string{"--config", file}, args...)...)
		require.NoError(t, err)
		return output
	}
	digest := sha256.Sum256([]byte("hi"))
	require.Equal(t, base64.StdEncoding.EncodeToString(digest[:])+"\n", string(run("hash", "sha256")))
	require.Equal(t, digest[:], run("hash", "sha256", "--encoding", "raw"))
	for _, key := range []string{"http.ca-encoding", "http.key-encoding", "http.cert-encoding"} {
		require.Equal(t, "raw\n", string(run("config", "get", key)))
	}
}

func TestExampleConfigurableFlagHelp(t *testing.T) {
	file := filepath.Join(t.TempDir(), "broken.toml")
	require.NoError(t, os.WriteFile(file, []byte("[broken"), 0o600))
	t.Setenv("SWYS_CONFIG", file)
	t.Setenv("SWYS_HTTP_TIMEOUT", "invalid-ambient-duration")
	run := func(args ...string) string {
		t.Helper()
		out, stderr, err := testcmd.RunStreams(t, cmd.NewCommand(), nil, append(args, "--help")...)
		require.NoError(t, err)
		require.Empty(t, stderr)
		return string(out)
	}

	http := run("rest")
	require.Contains(t, http, "Config: http.connect-timeout (inherits network.connect-timeout)")
	require.Contains(t, http, "swys config get KEY --explain")
	require.Contains(t, http, "swys config set KEY VALUE")
	require.Regexp(t, `--timeout duration[^\n]*\n +Config: http\.timeout \(inherits network\.timeout\)\n +-`, http)
	require.Regexp(t, `--http string[^\n]*\(default "auto"\)\n +Config: http\.http \(inherits network\.http\)\n +-`, http)
	require.Contains(t, http, "Config: global.style")
	// Environment names are derived from keys, so help states the rule once.
	require.NotContains(t, http, "Env:")
	require.Contains(t, http, "environment override named SWYS_ plus the key in capitals,\nwith . and - as _, such as SWYS_HTTP_CA_ENCODING.\n")
	require.NotContains(t, http, "invalid-ambient-duration")
	require.NotContains(t, http, "Config: http.insecure")
	require.NotContains(t, http, "Config: rest.")

	aes := run("aes", "encrypt")
	require.Contains(t, aes, "Config: aes.encrypt.chunk-size")
	require.Contains(t, aes, "such as SWYS_AES_ENCRYPT_CHUNK_SIZE.\n")
	require.NotContains(t, aes, "Config: aes.encrypt.kdf-")
	require.NotContains(t, aes, "Config: aes.encrypt.password")
	require.Contains(t, run("hash", "sha256"), "Config: hash.sha256.encoding (inherits global.encoding)")
	require.Regexp(t, `--lock[^\n]*\(default true\)\n +Config: config\.edit\.lock\n`, run("config", "edit"))
	require.NotContains(t, run("config", "list"), "Config: config.list.format")
	require.Contains(t, run(), "such as SWYS_GLOBAL_STYLE.\n")
}

func TestExampleHTTP3HintScope(t *testing.T) {
	t.Parallel()
	file := filepath.Join(t.TempDir(), "config.toml")
	run := func(args ...string) string {
		t.Helper()
		out, _, err := testcmd.RunStreams(t, cmd.NewCommandWithoutConfig(), nil, append([]string{"--config", file, "config"}, args...)...)
		require.NoError(t, err)
		return strings.TrimSpace(string(out))
	}
	run("set", "network.http3-dns-hint", "true")
	require.Equal(t, "true", run("get", "crpc.http3-dns-hint"))
	require.Equal(t, "false", run("get", "dns.http3-dns-hint"))
	run("set", "dns.http3-dns-hint", "true")
	run("set", "crpc.http3-dns-hint", "false")
	require.Equal(t, "true", run("get", "dns.http3-dns-hint"))
	require.Equal(t, "false", run("get", "crpc.http3-dns-hint"))
}
