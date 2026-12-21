package cmd

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sosheskaz/swys/cmd/internal/cli/settings"
)

func TestLoadedConfigProtectedFromOutput(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		link   func(string, string) error
		name   string
		public bool
	}{
		{name: "direct"},
		{name: "symlink", link: os.Symlink},
		{name: "public key hard link", link: os.Link, public: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			path := filepath.Join(dir, "config.toml")
			original := []byte("[global]\nstyle = 'plain'\n")
			require.NoError(t, os.WriteFile(path, original, 0o600))
			output := path
			if test.link != nil {
				output = filepath.Join(dir, "alias")
				if err := test.link(path, output); err != nil {
					t.Skipf("create alias: %v", err)
				}
			}
			args := []string{"hash", "sha256", "--output", output}
			private := filepath.Join(dir, "private.pem")
			if test.public {
				args = []string{"cert", "keygen", "--output", private, "--public-out", output}
			}
			root := NewCommandWithoutConfig()
			const payload = "hash this"
			input := strings.NewReader(payload)
			root.SetIn(input)
			_, _, err := executeRootCommandStreams(t, root, append(args, "--config", path)...)
			require.ErrorIs(t, err, settings.ErrConfigOutput)
			assert.Equal(t, len(payload), input.Len(), "preflight should precede payload input")
			assert.NoFileExists(t, private)
			data, readErr := os.ReadFile(path)
			require.NoError(t, readErr)
			assert.Equal(t, original, data)
		})
	}
}

// A destination can appear while the command is preparing its input.
func TestConfigProtectedAfterInputPreparation(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "config.toml")
	original := []byte("# keep this file\n")
	require.NoError(t, os.WriteFile(path, original, 0o600))
	output := filepath.Join(dir, "output")
	root := NewCommandWithoutConfig()
	root.SetIn(linkConfigOnRead{path, output})
	_, _, err := executeRootCommandStreams(t, root, "hash", "sha256", "--config", path, "--output", output)
	require.FileExists(t, output)
	require.ErrorIs(t, err, settings.ErrConfigOutput)
	data, readErr := os.ReadFile(path)
	require.NoError(t, readErr)
	assert.Equal(t, original, data)
}

type linkConfigOnRead struct{ config, output string }

func (r linkConfigOnRead) Read([]byte) (int, error) {
	if err := os.Link(r.config, r.output); err != nil {
		return 0, fmt.Errorf("publish config alias: %w", err)
	}
	return 0, io.EOF
}
