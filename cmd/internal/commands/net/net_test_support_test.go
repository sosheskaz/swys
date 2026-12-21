package net_test

import (
	"bytes"
	"crypto/tls"
	"net/http/httptest"
	"testing"

	"github.com/spf13/cobra"

	"github.com/sosheskaz/swys/cmd"
	"github.com/sosheskaz/swys/cmd/internal/cli/certinput"
	"github.com/sosheskaz/swys/cmd/internal/cli/commandio"
	"github.com/sosheskaz/swys/cmd/internal/cli/flagcompletion"
	"github.com/sosheskaz/swys/cmd/internal/cli/tlsconfig"
	netcmd "github.com/sosheskaz/swys/cmd/internal/commands/net"
	"github.com/sosheskaz/swys/cmd/internal/testcmd"
)

var (
	errInvalidNetworkFlags      = netcmd.ErrInvalidFlags
	errInvalidHostPort          = commandio.ErrInvalidHostPort
	errTLSClientKeyMismatch     = tlsconfig.ErrClientKeyMismatch
	errCertificatePathCollision = certinput.ErrPathCollision
	errTrailingCertificateData  = certinput.ErrTrailingData
	errTLSServerKeyMismatch     = netcmd.ErrServerKeyMismatch
)

const (
	netProtocolTCP = "tcp"
	netProtocolUDP = "udp"
	netProtocolTLS = "tls"
)

func newRootCmd(args ...string) *cobra.Command {
	if flagcompletion.IsRequest(args) {
		return cmd.NewCommandWithCompletions()
	}
	return cmd.NewCommandWithoutConfig()
}

type networkTestIdentity struct {
	caCert, serverCert, serverKey, clientCert, clientKey string
}

func createNetworkTestIdentity(t *testing.T) networkTestIdentity {
	t.Helper()
	identity := testcmd.CreateNetworkIdentity(t, cmd.NewCommandWithoutConfig)
	return networkTestIdentity{
		caCert: identity.CACert, serverCert: identity.ServerCert, serverKey: identity.ServerKey,
		clientCert: identity.ClientCert, clientKey: identity.ClientKey,
	}
}

func newTLSCertificateChain(t *testing.T) tls.Certificate {
	t.Helper()
	return testcmd.NewTLSCertificateChain(t)
}

func newChainTLSServer(t *testing.T) *httptest.Server {
	t.Helper()
	return testcmd.NewChainTLSServer(t)
}

func newNetCmd() *cobra.Command {
	root := newRootCmd()
	for _, command := range root.Commands() {
		if command.Name() == "net" {
			return command
		}
	}
	panic("net command missing from root")
}

func executeRootStreams(t *testing.T, args ...string) (string, string, error) {
	t.Helper()
	return executeRootCommandStreams(t, newRootCmd(args...), args...)
}

func executeRootCommandStreams(t *testing.T, root *cobra.Command, args ...string) (string, string, error) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	root.SetOut(&stdout)
	root.SetErr(&stderr)
	root.SetArgs(args)
	err := commandio.Execute(root)
	return stdout.String(), stderr.String(), err
}
