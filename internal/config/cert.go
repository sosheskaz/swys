package config

// Cert groups persistent defaults by certificate command.
type Cert struct {
	Connect    CertConnect    `toml:"connect"`
	Create     CertCreate     `toml:"create"`
	CSR        CertCSR        `toml:"csr"`
	Inspect    CertInspect    `toml:"inspect"`
	KeyConvert CertKeyConvert `toml:"key-convert"`
	KeyInspect CertKeyInspect `toml:"key-inspect"`
	KeyPublic  CertKeyPublic  `toml:"key-public"`
	Keygen     CertKeygen     `toml:"keygen"`
	Match      CertMatch      `toml:"match"`
	Verify     CertVerify     `toml:"verify"`
}

// CertConnect holds defaults for TLS inspection.
type CertConnect struct {
	QUICInitialPacketSize *int    `toml:"quic-initial-packet-size"`
	ConnectTimeout        *string `toml:"connect-timeout"`
	ALPN                  *string `toml:"alpn"`
	TLSMin                *string `toml:"tls-min"`
	TLSMax                *string `toml:"tls-max"`
	CAEncoding            *string `toml:"ca-encoding"`
	CertEncoding          *string `toml:"cert-encoding"`
	KeyEncoding           *string `toml:"key-encoding"`
	Select                *string `toml:"select"`
	Format                *string `toml:"format"`
	Encoding              *string `toml:"encoding"`
}

// CertCreate holds defaults for test certificate creation.
type CertCreate struct {
	Days               *int    `toml:"days"`
	CSREncoding        *string `toml:"csr-encoding"`
	KeyEncoding        *string `toml:"key-encoding"`
	IssuerCertEncoding *string `toml:"issuer-cert-encoding"`
	IssuerKeyEncoding  *string `toml:"issuer-key-encoding"`
	InputEncoding      *string `toml:"input-encoding"`
	Encoding           *string `toml:"encoding"`
}

// CertCSR holds defaults for signing requests.
type CertCSR struct {
	KeyEncoding   *string `toml:"key-encoding"`
	InputEncoding *string `toml:"input-encoding"`
	Encoding      *string `toml:"encoding"`
}

// CertInspect holds defaults for local certificate inspection.
type CertInspect struct {
	Select        *string `toml:"select"`
	Format        *string `toml:"format"`
	InputEncoding *string `toml:"input-encoding"`
	Encoding      *string `toml:"encoding"`
}

// CertKeyConvert holds defaults for key conversion.
type CertKeyConvert struct {
	InputEncoding *string `toml:"input-encoding"`
	Encoding      *string `toml:"encoding"`
}

// CertKeyInspect holds defaults for key inspection.
type CertKeyInspect struct {
	Format        *string `toml:"format"`
	InputEncoding *string `toml:"input-encoding"`
	Encoding      *string `toml:"encoding"`
}

// CertKeyPublic holds defaults for public key export.
type CertKeyPublic struct {
	To            *string `toml:"to"`
	InputEncoding *string `toml:"input-encoding"`
	Encoding      *string `toml:"encoding"`
}

// CertKeygen holds defaults for key generation.
type CertKeygen struct {
	Algorithm    *string `toml:"algorithm"`
	PublicFormat *string `toml:"public-format"`
	Encoding     *string `toml:"encoding"`
}

// CertMatch holds defaults for public key comparison.
type CertMatch struct {
	Format        *string `toml:"format"`
	CSREncoding   *string `toml:"csr-encoding"`
	CertEncoding  *string `toml:"cert-encoding"`
	KeyEncoding   *string `toml:"key-encoding"`
	InputEncoding *string `toml:"input-encoding"`
	Encoding      *string `toml:"encoding"`
}

// CertVerify holds defaults for certificate verification.
type CertVerify struct {
	Format                *string `toml:"format"`
	CAEncoding            *string `toml:"ca-encoding"`
	IntermediatesEncoding *string `toml:"intermediates-encoding"`
	InputEncoding         *string `toml:"input-encoding"`
	Encoding              *string `toml:"encoding"`
}
