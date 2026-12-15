package http

import (
	"context"
	"crypto/tls"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"

	"github.com/sosheskaz/swys/cmd/internal/cli/commandio"
	"github.com/sosheskaz/swys/cmd/internal/testcmd"
)

func TestHTTPDefaultURLScheme(t *testing.T) {
	t.Parallel()
	for _, test := range []struct{ input, want string }{
		{"example.com", "https://example.com"},
		{"localhost:8443/path?q=one", "https://localhost:8443/path?q=one"},
		{"[::1]:8443/path", "https://[::1]:8443/path"},
		{"//example.com/path", "https://example.com/path"},
		{"example.com/?next=http://other.test", "https://example.com/?next=http://other.test"},
		{"http://example.com", "http://example.com"},
		{"https://example.com", "https://example.com"},
	} {
		t.Run(test.input, func(t *testing.T) {
			t.Parallel()
			command := newHTTPCmd()
			command.Flags().AddFlagSet(command.PersistentFlags())
			_, address, err := httpMethodURL(command, []string{test.input})
			require.NoError(t, err)
			require.Equal(t, test.want, address.String())
		})
	}
	for _, input := range []string{"", "/path", "http://", "ftp://example.com", "localhost:bad", "http:/example.com", "https:/example.com"} {
		t.Run("invalid/"+input, func(t *testing.T) {
			t.Parallel()
			command := newHTTPCmd()
			command.Flags().AddFlagSet(command.PersistentFlags())
			if _, _, err := httpMethodURL(command, []string{input}); err == nil {
				t.Fatalf("invalid URL %q accepted", input)
			}
		})
	}
}

func TestHTTPFileUploadsHonorRequestContext(t *testing.T) {
	t.Parallel()
	file := filepath.Join(t.TempDir(), "upload")
	require.NoError(t, os.WriteFile(file, []byte("sample"), 0o600))
	for name, args := range map[string][]string{
		"input":     {"--input", file},
		"multipart": {"--file", "sample=" + file},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			cmd := &cobra.Command{}
			cmd.SetContext(t.Context())
			cmd.Flags().String("input", "", "")
			options := &httpOptions{}
			registerHTTPFlags(cmd, options)
			require.NoError(t, cmd.ParseFlags(args))

			// The command stays live when the request's own deadline expires.
			expired, stop := context.WithTimeout(cmd.Context(), 0)
			defer stop()
			initial, openErr := prepareHTTPBody(expired, cmd, options, http.MethodPost)
			if initial != nil {
				require.NoError(t, initial.Close())
				t.Error("expired request returned an upload body")
			}

			ctx, cancel := context.WithCancel(cmd.Context())
			defer cancel()
			body, err := prepareHTTPBody(ctx, cmd, options, http.MethodPost)
			require.NoError(t, err)
			require.NotNil(t, body)
			require.NoError(t, body.Close())
			require.NotNil(t, body.getBody)
			cancel()
			replayed, replayErr := body.getBody()
			if replayed != nil {
				if replayErr == nil {
					require.NoError(t, replayed.Close())
				}
				t.Errorf("canceled replay returned a %T in its io.ReadCloser", replayed)
			}
			require.ErrorIs(t, openErr, context.DeadlineExceeded)
			require.ErrorIs(t, replayErr, context.Canceled)
		})
	}
}

func newHTTPCmd() *cobra.Command { return NewCommand(commandio.NewLifecycle()) }

func newTLSCertificateChain(t *testing.T) tls.Certificate {
	t.Helper()
	return testcmd.NewTLSCertificateChain(t)
}
