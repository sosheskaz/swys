package config

// HTTP holds defaults for HTTP requests.
type HTTP struct {
	QUICInitialPacketSize *int    `toml:"quic-initial-packet-size"`
	Version               *string `toml:"http"`
	HTTP3DNSHint          *bool   `toml:"http3-dns-hint"`
	Method                *string `toml:"method"`
	Stdin                 *string `toml:"stdin"`
	Select                *string `toml:"select"`
	Format                *string `toml:"format"`
	Encoding              *string `toml:"encoding"`
	InputEncoding         *string `toml:"input-encoding"`
	Trace                 *bool   `toml:"trace"`
	Follow                *bool   `toml:"follow"`
	Fail                  *bool   `toml:"fail"`
	MaxRedirects          *int    `toml:"max-redirects"`
	ConnectTimeout        *string `toml:"connect-timeout"`
	Timeout               *string `toml:"timeout"`
	CAEncoding            *string `toml:"ca-encoding"`
	CertEncoding          *string `toml:"cert-encoding"`
	KeyEncoding           *string `toml:"key-encoding"`
}
