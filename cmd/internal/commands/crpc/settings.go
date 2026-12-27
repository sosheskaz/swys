package crpc

import (
	"fmt"
	"strconv"

	"github.com/spf13/cobra"

	"github.com/sosheskaz/swys/cmd/internal/cli/auth"
	"github.com/sosheskaz/swys/cmd/internal/cli/commandio"
	"github.com/sosheskaz/swys/cmd/internal/cli/httpflags"
	"github.com/sosheskaz/swys/cmd/internal/cli/rpcmode"
	"github.com/sosheskaz/swys/cmd/internal/cli/settings"
)

func (opts *options) invocation(cmd *cobra.Command) bool {
	target, err := selectTarget(cmd, cmd.Flags().Args())
	return err == nil && !target.mode.Discovery()
}

func (opts *options) remote(cmd *cobra.Command) bool {
	return opts.protoset == "" || opts.invocation(cmd)
}

func registerCRPCSettings(manager *settings.Manager, cmd *cobra.Command, opts *options) {
	invocation, remote := opts.invocation, opts.remote
	textDiscovery := func(c *cobra.Command) bool {
		target, err := selectTarget(c, c.Flags().Args())
		return err == nil && target.mode.Discovery() && target.mode != rpcmode.Template
	}
	mode := httpflags.Rule()
	mode.Applicable = remote
	manager.Register(cmd,
		mode, httpflags.HintRule(&opts.httpMode, remote, settings.NetworkHTTP3Hint),
		settings.QUICPacketSizeRule(func(c *cobra.Command) bool {
			target, err := selectTarget(c, c.Flags().Args())
			return err == nil && opts.quicPacketSizeApplies(target)
		}),
		settings.Rule{Name: flagReflectionTimeout, Applicable: func(c *cobra.Command) bool {
			return opts.protoset == "" && (opts.reflectSchema || !invocation(c))
		}},
		settings.Rule{
			Name: commandio.ConnectTimeoutFlagName, Fallback: "network.connect-timeout",
			Applicable: remote,
		},
		settings.Rule{Name: flagTimeout, Fallback: "network.timeout", Applicable: invocation},
		settings.Rule{Name: flagWait, Applicable: invocation},
		settings.Rule{Name: flagInputEncoding, Applicable: invocation},
		settings.Rule{
			Name: flagStdin, Choices: []string{stdinAuto, stdinNever, stdinAlways},
			Applicable: func(c *cobra.Command) bool {
				return !c.Flags().Changed(flagData) && !c.Flags().Changed(flagInput) && invocation(c)
			},
		},
		settings.Rule{
			Name: commandio.FormatFlagName, Builtin: "text (discovery), json (calls and templates), jsonl (multi-response streams)",
			FallbackApplicable: textDiscovery,
			Choices:            []string{formatText, formatPlain, formatJSON, formatJSONL},
			Accept: func(c *cobra.Command, format string) bool {
				return validCRPCFormat(textDiscovery(c), format)
			},
		},
		settings.Rule{Name: flagMaxMessageSize, Fallback: settings.RPCMessageSize, Applicable: invocation, Validate: func(value string) error {
			n, err := strconv.Atoi(value)
			if err != nil || n <= 0 {
				return fmt.Errorf("%w: --max-message-size must be positive", ErrInvalidFlags)
			}
			return nil
		}},
		settings.Rule{Name: "verbose"},
	)
	auth.ExplicitFlags(manager, cmd)
	manager.Explicit(cmd, flagProtoset, flagReflect, flagList, flagDescribe, flagTemplate, flagStream, flagData,
		flagHeader, "resolve", flagCA, flagSystemCA, flagCert, flagKey, flagServerName, flagInsecure, flagInsecureNoVerify)
}

func validCRPCFormat(discovery bool, format string) bool {
	if discovery {
		return format == formatText || format == formatPlain || format == formatJSON
	}
	return format == formatJSON || format == formatJSONL
}
