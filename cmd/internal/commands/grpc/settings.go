package grpc

import (
	"fmt"
	"strconv"

	"github.com/spf13/cobra"

	"github.com/sosheskaz/swys/cmd/internal/cli/auth"
	"github.com/sosheskaz/swys/cmd/internal/cli/commandio"
	"github.com/sosheskaz/swys/cmd/internal/cli/rpcmode"
	"github.com/sosheskaz/swys/cmd/internal/cli/settings"
)

func registerGRPCSettings(manager *settings.Manager, cmd *cobra.Command) {
	manager.Register(cmd,
		settings.Rule{
			Name: commandio.FormatFlagName, Builtin: "text (discovery), json (invocation and templates)",
			FallbackApplicable: func(c *cobra.Command) bool { return !grpcInvokes(c) },
			Choices:            []string{grpcFormatText, grpcFormatPlain, grpcFormatJSON},
			Applicable:         func(c *cobra.Command) bool { return !grpcCompletionBool(c, rpcmode.TemplateFlagName) },
		},
		settings.Rule{Name: "timeout", Fallback: "network.timeout"},
		settings.Rule{
			Name: "max-message-size", Fallback: settings.RPCMessageSize,
			Applicable: grpcInvokes,
			Validate: func(value string) error {
				n, err := strconv.Atoi(value)
				if err != nil || !settings.ValidRPCMessageSize(n) {
					return fmt.Errorf("%w: --max-message-size must be positive and allow a safe JSON limit", ErrInvalidOptions)
				}
				return nil
			},
		},
		settings.Rule{Name: "verbose"},
	)
	auth.ExplicitFlags(manager, cmd)
	manager.Explicit(cmd, "list", "describe", rpcmode.TemplateFlagName, "protoset", "data", "header", "plaintext",
		"cert", "key", "ca", "system-ca", "servername", grpcInsecureFlagName, "insecure-no-verify")
}
