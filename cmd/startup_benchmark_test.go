package cmd_test

import (
	"bytes"
	"crypto/sha256"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/sosheskaz/swys/cmd"
	"github.com/sosheskaz/swys/cmd/internal/testcmd"
)

func BenchmarkStartup(b *testing.B) {
	b.Run("CommandTree", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			cmd.NewCommand()
		}
	})

	input := make([]byte, 4096)
	digest := sha256.Sum256(input)
	cases := []startupCase{
		{name: "Missing", args: []string{"hash", "sha256", "--encoding", "raw"}},
		{name: "Disabled", args: []string{"--no-config", "hash", "sha256", "--encoding", "raw"}, file: "invalid TOML"},
		{name: "Environment", args: []string{"hash", "sha256"}, env: true},
		{name: "Typical", args: []string{"hash", "sha256"}, file: typicalStartupConfig},
		{name: "Large", args: []string{"hash", "sha256"}, file: largeStartupConfig},
	}

	for _, tc := range cases {
		b.Run("Execute/"+tc.name, func(b *testing.B) {
			tc.install(b)
			var out bytes.Buffer
			b.ReportAllocs()
			for b.Loop() {
				out.Reset()
				if err := testcmd.Run(b, cmd.NewCommand(), bytes.NewReader(input), &out, io.Discard, tc.args...); err != nil {
					b.Fatal(err)
				}
			}
			if !bytes.Equal(out.Bytes(), digest[:]) {
				b.Fatal("wrong SHA-256 digest")
			}
		})
	}

	b.Run("Process", func(b *testing.B) {
		// Time the actual standalone CLI including Go runtime startup. Building
		// once in the parent keeps compilation out of the leaf measurements.
		binary := filepath.Join(b.TempDir(), "swys")
		if runtime.GOOS == "windows" {
			binary += ".exe"
		}
		build := exec.CommandContext(b.Context(), "go", "build", "-trimpath", "-ldflags=-s -w", "-o", binary, "..")
		build.Env = append(os.Environ(), "CGO_ENABLED=0")
		if output, err := build.CombinedOutput(); err != nil {
			b.Fatalf("build swys: %v\n%s", err, output)
		}

		// First launch of a newly built executable may involve one-time OS
		// verification. Measure steady startup of an already used binary.
		if err := exec.CommandContext(b.Context(), binary, "--version").Run(); err != nil {
			b.Fatalf("warm up swys: %v", err)
		}

		b.Run("Version", func(b *testing.B) {
			benchmarkProcess(b, binary, startupCase{args: []string{"--version"}}, nil, nil)
		})
		for _, tc := range cases {
			b.Run("Hash/"+tc.name, func(b *testing.B) {
				benchmarkProcess(b, binary, tc, input, digest[:])
			})
		}
	})
}

type startupCase struct {
	name string
	file string
	args []string
	env  bool
}

func (tc startupCase) install(b *testing.B) {
	b.Helper()
	dir := tc.configDir(b)
	b.Setenv("XDG_CONFIG_HOME", dir)
	b.Setenv("APPDATA", dir)
	for _, name := range []string{
		"SWYS_CONFIG", "SWYS_GLOBAL_STYLE", "SWYS_GLOBAL_ENCODING", "SWYS_GLOBAL_INPUT_ENCODING",
		"SWYS_HASH_SHA256_ENCODING", "SWYS_HASH_SHA256_INPUT_ENCODING",
	} {
		// Setenv registers cleanup to restore the original value, even when
		// we need the variable absent rather than explicitly empty.
		b.Setenv(name, "")
		if err := os.Unsetenv(name); err != nil {
			b.Fatal(err)
		}
	}
	if tc.env {
		b.Setenv("SWYS_HASH_SHA256_ENCODING", "raw")
	}
}

func (tc startupCase) configDir(b *testing.B) string {
	b.Helper()
	dir := b.TempDir()
	if tc.file != "" {
		if err := os.Mkdir(filepath.Join(dir, "swys"), 0o700); err != nil {
			b.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "swys", "config.toml"), []byte(tc.file), 0o600); err != nil {
			b.Fatal(err)
		}
	}
	return dir
}

func benchmarkProcess(b *testing.B, binary string, tc startupCase, input, want []byte) {
	b.Helper()
	dir := tc.configDir(b)
	env := []string{"HOME=" + dir, "XDG_CONFIG_HOME=" + dir, "APPDATA=" + dir}
	if tc.env {
		env = append(env, "SWYS_HASH_SHA256_ENCODING=raw")
	}
	var out bytes.Buffer
	var cpu time.Duration
	for b.Loop() {
		out.Reset()
		process := exec.CommandContext(b.Context(), binary, tc.args...)
		process.Env = env
		process.Stdin = bytes.NewReader(input)
		process.Stdout = &out
		process.Stderr = os.Stderr
		if err := process.Run(); err != nil {
			b.Fatal(err)
		}
		cpu += process.ProcessState.UserTime() + process.ProcessState.SystemTime()
	}
	if want == nil {
		if !bytes.HasPrefix(out.Bytes(), []byte("swys version ")) {
			b.Fatal("unexpected version output")
		}
	} else if !bytes.Equal(out.Bytes(), want) {
		b.Fatal("wrong SHA-256 digest")
	}
	b.ReportMetric(float64(cpu.Nanoseconds())/float64(b.N), "child-cpu-ns/op")
}

// The hash command defaults to hex. Checking the raw digest proves that
// configured cases consumed the intended source.
const typicalStartupConfig = `[global]
style = "plain"

[network]
timeout = "30s"
connect-timeout = "5s"

[http]
follow = true
max-redirects = 5

[hash.sha256]
encoding = "raw"
`

const largeStartupConfig = typicalStartupConfig + `
[hash.md5]
encoding = "hex"
input-encoding = "raw"

[hash.sha1]
encoding = "hex"
input-encoding = "raw"

[hash.sha512]
encoding = "base64"
input-encoding = "raw"

[net.connect]
connect-timeout = "3s"
wait = "5s"
duplex = true
close-write = true
verbose = false

[net.listen]
connect-timeout = "0s"
wait = "10s"
duplex = false
verbose = true

[dns]
timeout = "3s"
port = 53
format = "plain"
select = "values"

[grpc]
timeout = "20s"
max-message-size = 4194304
verbose = true

[crpc]
timeout = "30s"
connect-timeout = "3s"
reflection-timeout = "5s"
max-message-size = 4194304
verbose = false

[cert.create]
days = 90

[cert.connect]
connect-timeout = "5s"
tls-min = "1.2"
tls-max = "1.3"

[cert.keygen]
algorithm = "ed25519"

[cert.inspect]
format = "json"

[aes.keygen]
bits = 256
key-format = "raw"

[aes.encrypt]
wire-format = "openpgp"
chunk-size = "1MiB"
encoding = "base64"

[aes.decrypt]
wire-format = "openpgp"
input-encoding = "base64"
`
