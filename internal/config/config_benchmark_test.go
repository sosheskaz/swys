package config_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sosheskaz/swys/internal/config"
)

func BenchmarkConfigRead(b *testing.B) {
	data := []byte(`[network]
timeout = "30s"

[http]
# Whole request timeout, including upload and response.
timeout = "2m"
follow = false
max-redirects = 5
`)
	path := filepath.Join(b.TempDir(), "config.toml")
	require.NoError(b, os.WriteFile(path, data, 0o600))
	b.Run("Decode", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if _, err := config.Decode(data); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("ReadAndDecode", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			contents, err := config.Read(path)
			if err != nil {
				b.Fatal(err)
			}
			if _, err := config.Decode(contents); err != nil {
				b.Fatal(err)
			}
		}
	})
}
