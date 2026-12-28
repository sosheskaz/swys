package settings

import (
	"errors"
	"fmt"
	"strconv"

	"github.com/spf13/cobra"

	"github.com/sosheskaz/swys/cmd/internal/cli/flagcompletion"
	"github.com/sosheskaz/swys/internal/quicclient"
)

// QUICPacketSizeFlag selects the starting UDP payload for outbound QUIC.
const QUICPacketSizeFlag = "quic-initial-packet-size"

// AddQUICPacketSize registers the same integer flag on each QUIC client.
func AddQUICPacketSize(cmd *cobra.Command, size *int, experimental bool) {
	usage := "initial QUIC UDP payload in bytes (1200–1452). Path MTU discovery may increase it after the handshake"
	if experimental {
		usage = "experimental: " + usage
	}
	cmd.PersistentFlags().IntVar(size, QUICPacketSizeFlag, quicclient.MinInitialPacketSize, usage)
	if err := flagcompletion.Register(cmd, QUICPacketSizeFlag, cobra.NoFileCompletions); err != nil {
		panic(err)
	}
}

// QUICPacketSizeRule only consults saved defaults after transport selection.
func QUICPacketSizeRule(applicable func(*cobra.Command) bool) Rule {
	return Rule{Name: QUICPacketSizeFlag, Fallback: networkQUICPacketSize, Applicable: applicable, Validate: validatePacketSizeSetting}
}

func validatePacketSizeSetting(value string) error {
	n, err := strconv.Atoi(value)
	if err != nil {
		return fmt.Errorf("%w: invalid QUIC initial packet size: %w", errInvalid, err)
	}
	if err := quicclient.ValidateInitialPacketSize(n); err != nil {
		return fmt.Errorf("%w: %w", errInvalid, err)
	}
	return nil
}

var errPacketSizeRequires = errors.New("--" + QUICPacketSizeFlag + " requires")

// ValidateQUICPacketSize rejects explicit options before opening files or dialing.
func ValidateQUICPacketSize(cmd *cobra.Command, size int, applicable bool, requirement string) error {
	if !cmd.Flags().Changed(QUICPacketSizeFlag) {
		return nil
	}
	if !applicable {
		return fmt.Errorf("%w %s", errPacketSizeRequires, requirement)
	}
	if err := quicclient.ValidateInitialPacketSize(size); err != nil {
		return fmt.Errorf("--%s: %w", QUICPacketSizeFlag, err)
	}
	return nil
}
