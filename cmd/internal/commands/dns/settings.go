package dns

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"github.com/sosheskaz/swys/cmd/internal/cli/commandio"
	"github.com/sosheskaz/swys/cmd/internal/cli/httpflags"
	"github.com/sosheskaz/swys/cmd/internal/cli/settings"
	"github.com/sosheskaz/swys/cmd/internal/cli/tlsconfig"
	"github.com/sosheskaz/swys/internal/dnsquery"
)

func registerDNSSettings(manager *settings.Manager, command *cobra.Command, options *dnsOptions) {
	mode := httpflags.Rule()
	mode.Applicable = usesDNSOverHTTPS
	mode.Description = "HTTP version for DNS over HTTPS. Ignored without an HTTPS resolver."
	manager.Register(command,
		mode, httpflags.HintRule(&options.httpMode, usesDNSOverHTTPS, ""),
		settings.QUICPacketSizeRule(func(cmd *cobra.Command) bool {
			for _, arg := range cmd.Flags().Args() {
				if raw, ok := strings.CutPrefix(arg, "@"); ok {
					query := dnsQuery{server: raw, port: options.port, portSet: cmd.Flags().Changed("port")}
					if err := parseDNSEndpoint(&query); err == nil && query.endpoint.CanUseQUIC(options.httpMode) {
						return true
					}
				}
			}
			return false
		}),
		settings.Rule{
			Name: "resolver", Choices: []string{dnsResolverSystem, dnsResolverDirect},
			Applicable: func(cmd *cobra.Command) bool { return !dnsDirectSelectorSupplied(cmd, cmd.Flags().Args()) },
		},
		settings.Rule{
			Name: "port", Validate: validateDNSPortSetting, Applicable: usesDefaultDNSPort,
			Description: "Default port for direct UDP and TCP queries without an endpoint port. Does not select direct DNS.",
		},
		settings.Rule{Name: "timeout", Fallback: "network.timeout"},
		settings.Rule{Name: "select", Choices: []string{dnsSelectResult, dnsSelectValues}},
		settings.Rule{Name: commandio.FormatFlagName, Choices: []string{dnsFormatText, dnsFormatPlain, dnsFormatJSON}},
	)
	manager.Explicit(command, "reverse", tlsconfig.CertFlagName, tlsconfig.KeyFlagName,
		tlsconfig.CAFlagName, tlsconfig.SystemCAFlagName, tlsconfig.ServerNameFlagName,
		dnsInsecureFlagName, tlsconfig.InsecureNoVerifyFlagName)
}

func validateDNSPortSetting(value string) error {
	port, err := strconv.Atoi(value)
	if err != nil {
		return fmt.Errorf("%w: invalid port: %w", ErrInvalidDNSOptions, err)
	}
	return validateDNSPort(port)
}

func usesDefaultDNSPort(cmd *cobra.Command) bool {
	// Only a direct plaintext lookup with no more specific port uses this setting.
	hasServer := false
	for _, arg := range cmd.Flags().Args() {
		raw, server := strings.CutPrefix(arg, "@")
		if !server {
			continue
		}
		hasServer = true
		if dnsquery.UsesPlaintextDefaultPort(raw) {
			return true
		}
	}
	return !hasServer && cmd.Flag("resolver").Value.String() == dnsResolverDirect
}

func usesDNSOverHTTPS(cmd *cobra.Command) bool {
	return usesDNSTransport(cmd, dnsquery.TransportHTTPS)
}

func usesDNSQUIC(cmd *cobra.Command, allowHTTP3 bool) bool {
	return usesDNSTransport(cmd, dnsquery.TransportQUIC) || allowHTTP3 && usesDNSOverHTTPS(cmd)
}

func usesDNSTransport(cmd *cobra.Command, transport dnsquery.Transport) bool {
	for _, arg := range cmd.Flags().Args() {
		if raw, ok := strings.CutPrefix(arg, "@"); ok {
			if endpoint, err := dnsquery.ParseEndpoint(raw, nil); err == nil && endpoint.Transport == transport {
				return true
			}
		}
	}
	return false
}
