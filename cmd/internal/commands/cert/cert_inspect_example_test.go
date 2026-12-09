package cert_test

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestExampleCertInspectUnrelatedCAs(t *testing.T) {
	t.Parallel()
	first := newCertVerifyMatchFixture(t, certFixtureOptions{})
	second := newCertVerifyMatchFixture(t, certFixtureOptions{})
	bundle := append(bytes.Clone(first.rootPEM), second.rootPEM...)

	stdout, stderr, err := executeCertTestWithInput(t, bundle, "cert", "inspect", "--format", "json")
	require.NoError(t, err)
	assert.Empty(t, stderr)
	var report struct {
		Certificates []struct {
			PEM    string `json:"pem"`
			Source string `json:"source"`
			IsCA   bool   `json:"is_ca"`
		} `json:"certificates"`
		Verification json.RawMessage `json:"verification"`
	}
	require.NoError(t, json.Unmarshal([]byte(stdout), &report))
	require.Len(t, report.Certificates, 2)
	for index, want := range [][]byte{first.rootPEM, second.rootPEM} {
		assert.Equal(t, string(want), report.Certificates[index].PEM)
		assert.Equal(t, "input", report.Certificates[index].Source)
		assert.True(t, report.Certificates[index].IsCA)
	}
	assert.Nil(t, report.Verification, "metadata inspection must omit verification entirely")
}

func TestCertificateReportsUseEncodedPublicKey(t *testing.T) {
	t.Parallel()
	// dsaCertPem from Go's crypto/x509/x509_test.go at go1.27.4 is a public
	// certificate whose DSA key x509 can parse but cannot marshal.
	dsaPEM, err := os.ReadFile("testdata/go-x509-dsa-certificate.txt")
	require.NoError(t, err)
	block, _ := pem.Decode(dsaPEM)
	require.NotNil(t, block)
	cert, err := x509.ParseCertificate(block.Bytes)
	require.NoError(t, err)
	require.Equal(t, x509.DSA, cert.PublicKeyAlgorithm)
	wantKey := base64.RawStdEncoding.EncodeToString(cert.RawSubjectPublicKeyInfo)
	wantFingerprint := strings.ReplaceAll(fmt.Sprintf("% X", sha256.Sum256(cert.RawSubjectPublicKeyInfo)), " ", ":")
	other := newCertVerifyMatchFixture(t, certFixtureOptions{})

	t.Run("inspect bundle", func(t *testing.T) {
		t.Parallel()
		bundle := append(bytes.Clone(other.rootPEM), dsaPEM...)
		output, _, err := executeCertTestWithInput(t, bundle, "cert", "inspect", "--format", "json")
		require.NoError(t, err)
		var report struct {
			Certificates []struct {
				Key         string `json:"public_key_base64"`
				Fingerprint string `json:"public_key_sha256_fingerprint"`
			} `json:"certificates"`
		}
		require.NoError(t, json.Unmarshal([]byte(output), &report))
		require.Len(t, report.Certificates, 2)
		assert.Equal(t, wantKey, report.Certificates[1].Key)
		assert.Equal(t, wantFingerprint, report.Certificates[1].Fingerprint)
	})

	t.Run("verify", func(t *testing.T) {
		t.Parallel()
		roots := writeCertTestFile(t, t.TempDir(), "other.pem", other.rootPEM)
		output, _, err := executeCertTestWithInput(t, dsaPEM, "cert", "verify", "--ca", roots, "--format", "json")
		require.ErrorIs(t, err, errCertificateReportNegative)
		var report struct {
			Fingerprints map[string]string `json:"public_fingerprints"`
		}
		require.NoError(t, json.Unmarshal([]byte(output), &report))
		assert.Equal(t, wantFingerprint, report.Fingerprints["public_key_sha256_fingerprint"])
	})
}
