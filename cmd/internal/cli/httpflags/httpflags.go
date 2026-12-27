// Package httpflags binds HTTP transport selection to commands that use it.
package httpflags

import (
	"strings"

	"github.com/spf13/cobra"

	"github.com/sosheskaz/swys/cmd/internal/cli/flagcompletion"
	"github.com/sosheskaz/swys/cmd/internal/cli/settings"
	"github.com/sosheskaz/swys/internal/httpclient"
)

// HintFlag opts into advisory HTTPS record queries.
const HintFlag = "http3-dns-hint"

// Register installs the command's HTTP mode and its offline completion.
func Register(cmd *cobra.Command, mode *string, hint *bool) {
	cmd.PersistentFlags().BoolVar(hint, HintFlag, false, "query DNS directly for an HTTPS record to prefer HTTP/3 in fullauto")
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

// HintRule applies after the mode is resolved. DNS over HTTPS deliberately
// omits the shared fallback so enabling hints elsewhere cannot affect DNS.
func HintRule(mode *string, eligible func(*cobra.Command) bool, fallback string) settings.Rule {
	return settings.Rule{Name: HintFlag, Fallback: fallback, Applicable: func(cmd *cobra.Command) bool {
		return *mode == httpclient.FullAuto && (eligible == nil || eligible(cmd))
	}}
}

// Validate checks a selection before the command opens any files or connections.
func Validate(mode string) error { return httpclient.ValidateMode(mode) }

// UsesQUIC reports whether this selection can open a QUIC route.
func UsesQUIC(mode string) bool {
	return mode == httpclient.HTTP3 || mode == httpclient.FullAuto
}
