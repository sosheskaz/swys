// Package config reads and edits the user defaults file independently of the CLI.
package config

// Config mirrors the nested TOML document. Nil leaves inherit a default, while
// non-nil leaves include explicit false, zero and empty string settings. Durations
// remain strings until a command needs them or the user requests full validation.
type Config struct {
	Config  Management `toml:"config"`
	Global  Global     `toml:"global"`
	Network Network    `toml:"network"`
	RPC     RPC        `toml:"rpc"`
	AES     AES        `toml:"aes"`
	Cert    Cert       `toml:"cert"`
	CRPC    CRPC       `toml:"crpc"`
	DNS     DNS        `toml:"dns"`
	GRPC    GRPC       `toml:"grpc"`
	Hash    Hash       `toml:"hash"`
	HTTP    HTTP       `toml:"http"`
	Net     Net        `toml:"net"`
}

// Management contains defaults for the config subcommands.
type Management struct {
	Edit struct {
		Lock *bool `toml:"lock"`
	} `toml:"edit"`
}

// Global holds defaults shared across command families.
type Global struct {
	Style         *string `toml:"style"`
	Format        *string `toml:"format"`
	Encoding      *string `toml:"encoding"`
	InputEncoding *string `toml:"input-encoding"`
	Verbose       *bool   `toml:"verbose"`
}

// Network supplies optional shared defaults for outbound network operations.
type Network struct {
	QUICInitialPacketSize *int    `toml:"quic-initial-packet-size"`
	HTTP3DNSHint          *bool   `toml:"http3-dns-hint"`
	HTTP                  *string `toml:"http"`
	Timeout               *string `toml:"timeout"`
	ConnectTimeout        *string `toml:"connect-timeout"`
}

// RPC supplies shared defaults for gRPC and Connect RPC calls.
type RPC struct {
	MaxMessageSize *int `toml:"max-message-size"`
}

// Hash holds independent defaults for each digest algorithm.
type Hash struct {
	MD5    HashOptions `toml:"md5"`
	SHA1   HashOptions `toml:"sha1"`
	SHA256 HashOptions `toml:"sha256"`
	SHA512 HashOptions `toml:"sha512"`
}

// HashOptions controls digest input and output encodings.
type HashOptions struct {
	Encoding      *string `toml:"encoding"`
	InputEncoding *string `toml:"input-encoding"`
}
