package settings

import (
	"io"
	"testing"
	"time"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"

	"github.com/sosheskaz/swys/internal/config"
)

func TestResolve(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, specific, shared string
		args                   []string
		want                   time.Duration
		reads                  int
		explicit               bool
	}{
		{name: "command file", want: 3 * time.Second, reads: 1},
		{name: "shared environment", shared: "4s", want: 4 * time.Second, reads: 1},
		{name: "command environment", specific: "5s", shared: "4s", want: 5 * time.Second, reads: 1},
		{name: "explicit zero", specific: "bad", args: []string{"--timeout=0"}, explicit: true, reads: 1},
		{name: "disabled", specific: "bad", args: []string{"--no-config"}},
		{name: "help", specific: "bad", args: []string{"--help"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			m := NewManager()
			root := &cobra.Command{Use: "swys"}
			AddFlags(root)
			root.PersistentFlags().String("style", "auto", "")
			root.SetOut(io.Discard)
			c := &cobra.Command{Use: "http", Run: func(*cobra.Command, []string) {}}
			timeout := c.Flags().Duration("timeout", 0, "")
			root.AddCommand(c)
			m.Register(c, Rule{Name: "timeout", Fallback: networkTimeout})
			m.Bind(c)
			reads := 0
			m.read = func(path string) ([]byte, error) {
				reads++
				require.Equal(t, "test.toml", path)
				return []byte("http.timeout='3s'\nnetwork.timeout='2s'"), nil
			}
			m.lookup = func(name string) (string, bool) {
				require.Positive(t, tc.reads, "unexpected lookup of %s", name)
				switch name {
				case "SWYS_CONFIG":
					return "test.toml", true
				case "SWYS_GLOBAL_STYLE":
					return "", false
				case "SWYS_HTTP_TIMEOUT":
					return tc.specific, tc.specific != ""
				case "SWYS_NETWORK_TIMEOUT":
					return tc.shared, tc.shared != ""
				default:
					t.Fatalf("unrelated lookup: %s", name)
					return "", false
				}
			}
			root.SetArgs(append([]string{"http", "example.test"}, tc.args...))
			require.NoError(t, root.Execute())
			require.Equal(t, tc.reads, reads)
			require.Equal(t, tc.want, *timeout)
			require.Equal(t, tc.explicit, c.Flags().Changed("timeout"))
			require.Equal(t, tc.want != 0, Configured(c, "timeout"))
		})
	}
}

func TestInapplicableOverrideFallsThrough(t *testing.T) {
	t.Parallel()
	m := NewManager()
	root := &cobra.Command{Use: "swys"}
	AddFlags(root)
	root.PersistentFlags().String("style", "auto", "")
	c := &cobra.Command{Use: "http", Run: func(*cobra.Command, []string) {}}
	format := c.Flags().String("format", "raw", "")
	root.AddCommand(c)
	m.Register(c, Rule{Name: "format", Accept: func(_ *cobra.Command, v string) bool { return v != "text" }})
	m.Bind(c)
	m.lookup = func(name string) (string, bool) { return "text", name == "SWYS_HTTP_FORMAT" }
	m.read = func(string) ([]byte, error) { return []byte("http.format='json'"), nil }
	root.SetArgs([]string{"--config", "test.toml", "http", "example.test"})
	require.NoError(t, root.Execute())
	require.Equal(t, "json", *format)
}

func BenchmarkConfigResolve(b *testing.B) {
	file, err := config.Decode([]byte("network.timeout='30s'"))
	require.NoError(b, err)
	s := sources{file: file, env: func(string) (string, bool) { return "", false }}
	target := binding{key: "http.timeout", rule: &Rule{Fallback: networkTimeout}}
	b.ReportAllocs()
	for b.Loop() {
		l, ok := s.winner(target)
		if !ok {
			b.Fatal("missing shared timeout")
		}
		if _, parseErr := target.parseLayer(l); parseErr != nil {
			b.Fatal(parseErr)
		}
	}
}
