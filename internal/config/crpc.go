package config

// CRPC holds defaults for Connect RPC discovery and invocation.
type CRPC struct {
	QUICInitialPacketSize *int    `toml:"quic-initial-packet-size"`
	HTTP3DNSHint          *bool   `toml:"http3-dns-hint"`
	HTTP                  *string `toml:"http"`
	ReflectionTimeout     *string `toml:"reflection-timeout"`
	Wait                  *string `toml:"wait"`
	Stdin                 *string `toml:"stdin"`
	Format                *string `toml:"format"`
	Encoding              *string `toml:"encoding"`
	InputEncoding         *string `toml:"input-encoding"`
	ConnectTimeout        *string `toml:"connect-timeout"`
	Timeout               *string `toml:"timeout"`
	MaxMessageSize        *int    `toml:"max-message-size"`
	Verbose               *bool   `toml:"verbose"`
	CAEncoding            *string `toml:"ca-encoding"`
	CertEncoding          *string `toml:"cert-encoding"`
	KeyEncoding           *string `toml:"key-encoding"`
}
