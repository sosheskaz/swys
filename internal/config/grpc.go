package config

// GRPC holds defaults for gRPC discovery and invocation.
type GRPC struct {
	Format         *string `toml:"format"`
	Encoding       *string `toml:"encoding"`
	Timeout        *string `toml:"timeout"`
	MaxMessageSize *int    `toml:"max-message-size"`
	Verbose        *bool   `toml:"verbose"`
	CAEncoding     *string `toml:"ca-encoding"`
	CertEncoding   *string `toml:"cert-encoding"`
	KeyEncoding    *string `toml:"key-encoding"`
}
