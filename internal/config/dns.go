package config

// DNS holds defaults for DNS queries.
type DNS struct {
	QUICInitialPacketSize *int    `toml:"quic-initial-packet-size"`
	HTTP3DNSHint          *bool   `toml:"http3-dns-hint"`
	HTTP                  *string `toml:"http"`
	Resolver              *string `toml:"resolver"`
	Port                  *int    `toml:"port"`
	Timeout               *string `toml:"timeout"`
	Select                *string `toml:"select"`
	Format                *string `toml:"format"`
	Encoding              *string `toml:"encoding"`
	CAEncoding            *string `toml:"ca-encoding"`
	CertEncoding          *string `toml:"cert-encoding"`
	KeyEncoding           *string `toml:"key-encoding"`
}
