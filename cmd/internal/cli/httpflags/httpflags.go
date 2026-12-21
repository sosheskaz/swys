// Package httpflags binds HTTP transport selection to commands that use it.
package httpflags

import (
	"strings"

	"github.com/spf13/cobra"

	"github.com/sosheskaz/swys/cmd/internal/cli/flagcompletion"
	"github.com/sosheskaz/swys/cmd/internal/cli/settings"
	"github.com/sosheskaz/swys/internal/httpclient"
)

// Register installs the command's HTTP mode and its offline completion.
func Register(cmd *cobra.Command, mode *string) {
	cmd.PersistentFlags().StringVar(mode, "http", httpclient.Auto, "HTTP version ("+strings.Join(httpclient.Modes(), ", ")+"). "+
		"On direct HTTPS, fullauto races QUIC and TCP handshakes and sends the request only over the winner")
	if err := flagcompletion.Register(cmd, "http", func(_ *cobra.Command, _ []string, prefix string) ([]string, cobra.ShellCompDirective) {
		var matches []string
		for _, m := range httpclient.Modes() {
			if strings.HasPrefix(m, strings.ToLower(prefix)) {
				matches = append(matches, m)
			}
		}
		return matches, cobra.ShellCompDirectiveNoFileComp
	}); err != nil {
		panic(err)
	}
}

// Rule inherits a shared selection unless the command has its own preference.
func Rule() settings.Rule {
	return settings.Rule{Name: "http", Fallback: settings.NetworkHTTP, Choices: httpclient.Modes()}
}

// Validate checks a selection before the command opens any files or connections.
func Validate(mode string) error { return httpclient.ValidateMode(mode) }
