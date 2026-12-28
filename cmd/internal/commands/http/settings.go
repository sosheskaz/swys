package http

import (
	"fmt"
	"strconv"

	"github.com/spf13/cobra"

	"github.com/sosheskaz/swys/cmd/internal/cli/auth"
	"github.com/sosheskaz/swys/cmd/internal/cli/commandio"
	"github.com/sosheskaz/swys/cmd/internal/cli/httpflags"
	"github.com/sosheskaz/swys/cmd/internal/cli/settings"
)

func registerHTTPSettings(manager *settings.Manager, cmd *cobra.Command, options *httpOptions) {
	manager.Register(cmd,
		httpflags.Rule(),
		httpflags.HintRule(&options.httpVersion, nil, settings.NetworkHTTP3Hint),
		settings.Rule{
			Name: "stdin", Choices: []string{httpStdinAuto, httpStdinNever, httpStdinAlways},
			Applicable: func(c *cobra.Command) bool { return !httpHasBodySource(c) },
		},
		settings.Rule{Name: "method", Builtin: "GET (POST with a body)", Validate: func(value string) error {
			if !httpToken(value) {
				return fmt.Errorf("%w: invalid HTTP method", ErrInvalidFlags)
			}
			return nil
		}, Applicable: func(c *cobra.Command) bool {
			return !httpHasBodySource(c) && options.stdin != httpStdinAlways
		}},
		settings.Rule{
			Name: "select", Choices: []string{httpSelectBody, httpSelectResponse},
			Accept: func(c *cobra.Command, selection string) bool {
				return !c.Flags().Changed(commandio.FormatFlagName) || httpFormatMatches(selection, options.format)
			},
		},
		settings.Rule{
			Name: commandio.FormatFlagName, Builtin: "raw (body), text (response)",
			FallbackApplicable: func(*cobra.Command) bool { return options.selection == httpSelectResponse },
			Choices:            []string{httpFormatRaw, httpFormatJSON, httpFormatText, httpFormatPlain},
			Accept:             func(_ *cobra.Command, format string) bool { return httpFormatMatches(options.selection, format) },
		},
		settings.Rule{Name: commandio.InputEncodingFlagName, Applicable: func(c *cobra.Command) bool {
			return c.Flags().Changed("input") || c.Flags().Changed(httpDataFlagName) || c.Flags().Changed(httpFormatJSON) ||
				httpBodyUsesStdin(c, options, c.Flag("method").Value.String())
		}},
		settings.Rule{Name: "trace"}, settings.Rule{Name: "follow"}, settings.Rule{Name: "fail"},
		settings.Rule{
			Name: "max-redirects", Applicable: func(*cobra.Command) bool { return options.follow },
			Validate: func(value string) error {
				n, err := strconv.Atoi(value)
				if err != nil || n < 0 {
					return fmt.Errorf("%w: max-redirects cannot be negative", ErrInvalidFlags)
				}
				return nil
			},
		},
		settings.Rule{Name: commandio.ConnectTimeoutFlagName, Fallback: "network.connect-timeout"},
		settings.Rule{Name: "timeout", Fallback: "network.timeout"},
		settings.QUICPacketSizeRule(func(c *cobra.Command) bool {
			method, address, err := httpMethodURL(c, c.Flags().Args())
			if err != nil {
				return false
			}
			headers, err := parseHTTPHeaders(options.headers)
			return err == nil && options.quicPacketSizeApplies(method, address, headers)
		}),
	)
	auth.ExplicitFlags(manager, cmd)
	manager.Explicit(cmd, "header", "resolve", httpDataFlagName, httpFormatJSON, "form", "file",
		"cert", "key", "ca", "system-ca", "servername", httpInsecureFlagName, "insecure-no-verify")
}

func httpFormatMatches(selection, format string) bool {
	if selection == httpSelectResponse {
		return format == httpFormatText || format == httpFormatPlain || format == httpFormatJSON
	}
	return format == httpFormatRaw || format == httpFormatJSON
}
