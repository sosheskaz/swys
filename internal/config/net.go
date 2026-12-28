package config

// Net groups defaults for outbound connections and listeners.
type Net struct {
	Connect NetConnect `toml:"connect"`
	Listen  NetOptions `toml:"listen"`
}

// NetConnect includes settings available only to outbound clients.
type NetConnect struct {
	NetOptions
	QUICInitialPacketSize *int `toml:"quic-initial-packet-size"`
}

// NetOptions holds the tuning and encoding defaults shared by net commands.
type NetOptions struct {
	ConnectTimeout *string `toml:"connect-timeout"`
	Wait           *string `toml:"wait"`
	CloseWrite     *bool   `toml:"close-write"`
	Duplex         *bool   `toml:"duplex"`
	Verbose        *bool   `toml:"verbose"`
	ALPN           *string `toml:"alpn"`
	Encoding       *string `toml:"encoding"`
	InputEncoding  *string `toml:"input-encoding"`
	CAEncoding     *string `toml:"ca-encoding"`
	CertEncoding   *string `toml:"cert-encoding"`
	KeyEncoding    *string `toml:"key-encoding"`
}
