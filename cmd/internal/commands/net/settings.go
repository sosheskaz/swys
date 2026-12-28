package net

import (
	"github.com/spf13/cobra"

	"github.com/sosheskaz/swys/cmd/internal/cli/commandio"
	"github.com/sosheskaz/swys/cmd/internal/cli/settings"
	"github.com/sosheskaz/swys/cmd/internal/cli/tlsconfig"
)

func registerNetSettings(manager *settings.Manager, cmd *cobra.Command) {
	timeout := settings.Rule{Name: netConnectTimeoutFlagName}
	wait := settings.Rule{Name: netWaitFlagName, Applicable: netStreamSetting}
	if cmd.Name() == netConnectCommandName {
		timeout.Fallback = "network.connect-timeout"
		manager.Register(cmd, settings.QUICPacketSizeRule(func(c *cobra.Command) bool {
			protocol, err := networkProtocolFromCommand(c)
			return err == nil && protocol == netProtocolQUIC
		}))
		wait.Applicable = nil
		wait.Builtin = "0s (TCP/TLS/QUIC), 5s (UDP)"
		manager.Explicit(cmd, tlsconfig.ServerNameFlagName, netResolveFlagName,
			netInsecureFlagName, tlsconfig.InsecureNoVerifyFlagName)
	} else {
		manager.Explicit(cmd, netRecvOnlyFlagName)
		manager.Register(cmd, settings.Rule{Name: commandio.InputEncodingFlagName, Applicable: func(c *cobra.Command) bool {
			return !netReceiveOnlySelected(c)
		}})
	}
	manager.Register(cmd, timeout, wait,
		settings.Rule{Name: netCloseWriteFlagName, Applicable: netSendingStreamSetting},
		settings.Rule{Name: netDuplexFlagName, Applicable: netSendingStreamSetting},
		settings.Rule{Name: "verbose"},
		settings.Rule{
			Name: netALPNFlagName, Validate: validateNetALPNSetting, Applicable: netTLSSetting,
			Description: "comma-separated TLS ALPN protocols for --tls (empty disables). " +
				"Experimental --quic ignores this setting and defaults to swys-raw/1",
		},
	)
	manager.Explicit(cmd, netProtocolUDP, netProtocolTLS, netProtocolQUIC,
		tlsconfig.CertFlagName, tlsconfig.KeyFlagName, tlsconfig.CAFlagName, tlsconfig.SystemCAFlagName)
}

func netStreamSetting(cmd *cobra.Command) bool {
	protocol, err := networkProtocolFromCommand(cmd)
	return err == nil && protocol != netProtocolUDP
}

func netSendingStreamSetting(cmd *cobra.Command) bool {
	protocol, err := networkProtocolFromCommand(cmd)
	return err == nil && (protocol == netProtocolTCP || protocol == netProtocolTLS) && !netReceiveOnlySelected(cmd)
}

func netTLSSetting(cmd *cobra.Command) bool {
	protocol, err := networkProtocolFromCommand(cmd)
	return err == nil && protocol == netProtocolTLS
}

func validateNetALPNSetting(text string) error {
	_, err := parseALPN(text)
	return err
}
