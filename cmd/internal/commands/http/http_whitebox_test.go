package http

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sosheskaz/swys/cmd/internal/cli/commandio"
	"github.com/sosheskaz/swys/cmd/internal/testcmd"
)

func TestHTTPRedirectDropsAuthorizationAndUserinfoAfterLeavingTLS(t *testing.T) {
	t.Parallel()
	check, _ := httpRedirectChecker(&httpOptions{follow: true, maxRedirects: 10}, false)
	origin := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://example.test/start", http.NoBody)
	via := []*http.Request{origin}
	for _, hop := range []struct {
		address string
		omit    bool
	}{
		{"https://example.test/secure", false},
		{"http://example.test/plain", true},
		{"https://example.test/back", true},
	} {
		next := httptest.NewRequestWithContext(t.Context(), http.MethodGet, hop.address, http.NoBody)
		next.Header.Set("Authorization", "example")
		next.URL.User = url.User("example")
		require.NoError(t, check(next, via))
		if hop.omit {
			assert.Empty(t, next.Header.Values("Authorization"), hop.address)
			assert.Nil(t, next.URL.User, hop.address)
		} else {
			assert.Equal(t, "example", next.Header.Get("Authorization"), hop.address)
			assert.NotNil(t, next.URL.User, hop.address)
		}
		via = append(via, next)
	}
}

func TestHTTPDeclinedRedirectLeavesReplaySourceUnopened(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.URL.Path != "/" {
			t.Errorf("unexpected request to %s", request.URL.Path)
		}
		writer.Header().Set("Location", "/next")
		writer.WriteHeader(http.StatusTemporaryRedirect)
		_, err := io.WriteString(writer, "last response")
		assert.NoError(t, err)
	}))
	t.Cleanup(server.Close)

	for _, follow := range []bool{false, true} {
		body := &httpBody{reader: strings.NewReader("sample"), length: 6}
		request, err := http.NewRequestWithContext(t.Context(), http.MethodPost, server.URL, body)
		require.NoError(t, err)
		request.ContentLength = body.length
		opened := 0
		request.GetBody = func() (io.ReadCloser, error) {
			opened++
			return io.NopCloser(strings.NewReader("sample")), nil
		}
		var stdout bytes.Buffer
		command := newHTTPCmd()
		command.SetOut(&stdout)
		prepared := &httpPreparedRequest{request: request, body: body, cancel: func() {}}
		err = executeHTTPRequest(command, &httpOptions{follow: follow, maxRedirects: 0}, prepared)
		if follow {
			require.ErrorIs(t, err, errHTTPRedirect)
		} else {
			require.NoError(t, err)
		}
		assert.Equal(t, "last response", stdout.String())
		assert.Zero(t, opened, "follow=%t", follow)
	}
}

func TestHTTPUnavailableReplaySourceReturnsNilBody(t *testing.T) {
	t.Parallel()
	for _, source := range []string{"input", "multipart"} {
		t.Run(source, func(t *testing.T) {
			t.Parallel()
			file := filepath.Join(t.TempDir(), "sample")
			require.NoError(t, os.WriteFile(file, []byte("sample"), 0o600))
			var body *httpBody
			var err error
			if source == "input" {
				body, err = httpSourceBody(t.Context(), file, nil, func(r io.Reader) io.Reader { return r }, true)
			} else {
				body, err = httpMultipartBodyWithBoundary(t.Context(), &httpOptions{files: []string{"sample=" + file}}, "")
			}
			require.NoError(t, err)
			require.NoError(t, body.Close())
			require.NoError(t, os.Remove(file))
			replayed, err := body.getBody()
			require.ErrorIs(t, err, os.ErrNotExist)
			if replayed != nil {
				t.Errorf("failed replay returned a %T in its io.ReadCloser", replayed)
			}
		})
	}
}

func TestHTTPTransportReceivesOriginalReplayCapability(t *testing.T) {
	t.Parallel()
	for _, source := range []string{"literal", "stream"} {
		t.Run(source, func(t *testing.T) {
			t.Parallel()
			var input io.Reader = strings.NewReader("sample")
			if source == "stream" {
				input = io.NopCloser(input)
			}
			request, err := http.NewRequestWithContext(t.Context(), http.MethodPut, "https://example.test", input)
			require.NoError(t, err)
			transport := httpRoundTripperFunc(func(wire *http.Request) (*http.Response, error) {
				require.NoError(t, wire.Body.Close())
				if source == "stream" {
					assert.Nil(t, wire.GetBody)
				} else if assert.NotNil(t, wire.GetBody) {
					body, err := wire.GetBody()
					require.NoError(t, err)
					replay, err := io.ReadAll(body)
					assert.NoError(t, body.Close())
					assert.NoError(t, err)
					assert.Equal(t, "sample", string(replay))
				}
				return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody}, nil
			})
			response, err := doHTTPWithRedirects(request, transport, &httpOptions{follow: true})
			require.NoError(t, err)
			require.NoError(t, response.Body.Close())
		})
	}
}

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
