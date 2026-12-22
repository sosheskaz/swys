package cert_test

import (
	"bytes"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	rootcmd "github.com/sosheskaz/swys/cmd"
	"github.com/sosheskaz/swys/cmd/internal/testcmd"
)

func TestCertConfiguredLifetimeExample(t *testing.T) {
	t.Parallel()
	file := writeCertTestFile(t, t.TempDir(), "config.toml", []byte(`
[cert.keygen]
algorithm = "ecdsa-p256"

[cert.create]
days = 14
`))
	key := runConfiguredCert(t, file, nil, "keygen")
	for _, tt := range []struct {
		name  string
		flags []string
		days  int
	}{
		{"leaf", nil, 14},
		{"authority", []string{"--ca", "--subject", "CN=Local Test CA"}, 14},
		{"explicit", []string{"--days", "7"}, 7},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			before := time.Now().Truncate(time.Second)
			out := runConfiguredCert(t, file, key, append([]string{"create", "--key", "-"}, tt.flags...)...)
			cert := parseCSRIssueCertificatePEM(t, out)
			require.Equal(t, x509.ECDSA, cert.PublicKeyAlgorithm)
			start := cert.NotAfter.AddDate(0, 0, -tt.days)
			require.WithinRange(t, start, before, time.Now(), "expiration %v, expected %d days", cert.NotAfter, tt.days)
		})
	}
}

func TestCertConfiguredOperandDecodesStdinOnce(t *testing.T) {
	t.Parallel()
	file := writeCertTestFile(t, t.TempDir(), "config.toml", []byte(`
[cert.create]
input-encoding = "hex"
key-encoding = "base64"
csr-encoding = "unused-invalid"
`))
	key := runConfiguredCert(t, file, nil, "keygen")
	encoded := []byte(base64.StdEncoding.EncodeToString(key))
	parseCSRIssueCertificatePEM(t, runConfiguredCert(t, file, encoded, "create", "--key", "-"))
	encoded = []byte(hex.EncodeToString(key))
	parseCSRIssueCertificatePEM(t, runConfiguredCert(t, file, encoded, "create", "--key", "-", "--input-encoding", "hex"))
	parseCSRIssueCertificatePEM(t, runConfiguredCert(t, file, key, "create", "--key", "-", "--key-encoding", "raw"))
}

func TestCertConfiguredTrustAnchorAndChainDecodeIndependently(t *testing.T) {
	t.Parallel()
	fixture := newCertificateCAFixture(t)
	file := writeCertTestFile(t, t.TempDir(), "config.toml", []byte(`
[cert.verify]
format = "json"
input-encoding = "hex"
ca-encoding = "base64"
`))
	chain := bytes.Join([][]byte{fixture.leafPEM, fixture.intermediatePEM}, nil)
	report := runConfiguredCert(t, file, []byte(hex.EncodeToString(chain)), "verify", "--ca-data", base64.StdEncoding.EncodeToString(fixture.rootPEM))
	assertCertBooleanReport(t, string(report), "verified", true)
}

func TestCertConnectQUICIgnoresConfiguredTCPALPN(t *testing.T) {
	t.Parallel()
	identity := testcmd.CreateNetworkIdentity(t, rootcmd.NewCommandWithoutConfig)
	address, _ := newCertificateQUICServer(t, &identity, "h3")
	for _, test := range []struct {
		name, alpn string
		protocols  []string
	}{
		{"empty", "", nil},
		{"TCP protocols", "h2,http/1.1", []string{"h2", "http/1.1"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			file := writeCertTestFile(t, t.TempDir(), "config.toml", []byte("[cert.connect]\nalpn = '"+test.alpn+"'\n"))
			tcp, hellos := newClientHelloRecordingTLSServer(t)
			runConfiguredCert(t, file, nil, "connect", tcp)
			require.Len(t, hellos, 1)
			require.Equal(t, test.protocols, (<-hellos).SupportedProtos)
			output := runConfiguredCert(t, file, nil, "connect", address, "--quic", "--format", "json")
			require.Equal(t, certificateFileDER(t, identity.ServerCert), connectLeafDER(t, string(output)))
		})
	}
}

func TestCertConfiguredTLSBoundsCheckedTogether(t *testing.T) {
	t.Parallel()
	file := writeCertTestFile(t, t.TempDir(), "config.toml", []byte(`
[cert.connect]
tls-min = "1.3"
tls-max = "1.2"
`))
	_, _, err := testcmd.RunStreams(t, rootcmd.NewCommandWithoutConfig(), nil, "--config", file, "config", "validate")
	require.ErrorContains(t, err, "cannot exceed --tls-max")
}

func TestCertVerifyPurposeRequiresExplicitFlag(t *testing.T) { //nolint:paralleltest // t.Setenv changes the process environment.
	dir := t.TempDir()
	rejected := writeCertTestFile(t, dir, "rejected.toml", []byte("[cert.verify]\npurpose = 'any'\n"))
	_, _, err := testcmd.RunStreams(t, rootcmd.NewCommandWithoutConfig(), nil, "--config", rejected, "config", "validate")
	require.ErrorContains(t, err, "cert.verify.purpose")

	// A client-only certificate exposes an unintended override of the server default.
	client := newCertVerifyMatchFixture(t, certFixtureOptions{extKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
	path := writeCertTestFile(t, dir, "config.toml", nil)
	chain := writeCertTestFile(t, dir, "chain.pem", client.leafPEM, client.intermediatePEM)
	root := writeCertTestFile(t, dir, "ca.pem", client.rootPEM)
	args := []string{
		"--config", path, "--style", "plain", "cert", "verify",
		"--input", chain, "--input-encoding", "raw", "--ca", root, "--ca-encoding", "raw",
		"--at", certTestCurrentTime.Format(certTestRFC3339), "--format", "json", "--encoding", "raw",
	}
	for _, purpose := range []string{"any", "invalid"} {
		t.Setenv("SWYS_CERT_VERIFY_PURPOSE", purpose)
		out, _, verifyErr := testcmd.RunStreams(t, rootcmd.NewCommand(), nil, args...)
		require.ErrorIs(t, verifyErr, errCertificateReportNegative)
		assertCertBooleanReport(t, string(out), "verified", false)
	}
	out, _, err := testcmd.RunStreams(t, rootcmd.NewCommand(), nil, append(args, "--purpose", "any")...)
	require.NoError(t, err)
	assertCertBooleanReport(t, string(out), "verified", true)
}

func runConfiguredCert(t *testing.T, file string, input []byte, args ...string) []byte {
	t.Helper()
	argv := append([]string{"--config", file, "cert"}, args...)
	out, diagnostics, err := testcmd.RunStreams(t, rootcmd.NewCommandWithoutConfig(), bytes.NewReader(input), argv...)
	require.NoError(t, err, "swys cert %v: %s", args, diagnostics)
	return out
}
