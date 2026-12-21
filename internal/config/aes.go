package config

// AES groups defaults by operation. Key and password sources are always explicit.
type AES struct {
	Encrypt    AESEncrypt    `toml:"encrypt"`
	Decrypt    AESDecrypt    `toml:"decrypt"`
	Keygen     AESKeygen     `toml:"keygen"`
	KeyConvert AESKeyConvert `toml:"key-convert"`
	KeyInspect AESKeyInspect `toml:"key-inspect"`
}

// AESEncrypt includes password cost settings only for new messages.
type AESEncrypt struct {
	WireFormat     *string `toml:"wire-format"`
	KeyFormat      *string `toml:"key-format"`
	ChunkSize      *string `toml:"chunk-size"`
	HKDFHash       *string `toml:"hkdf-hash"`
	DerivedKeyBits *int    `toml:"derived-key-bits"`
	KDFMemory      *string `toml:"kdf-memory"`
	KDFPasses      *int    `toml:"kdf-passes"`
	KDFParallelism *int    `toml:"kdf-parallelism"`
	InputEncoding  *string `toml:"input-encoding"`
	Encoding       *string `toml:"encoding"`
}

// AESDecrypt holds defaults for opening an existing stream.
type AESDecrypt struct {
	WireFormat     *string `toml:"wire-format"`
	KeyFormat      *string `toml:"key-format"`
	ChunkSize      *string `toml:"chunk-size"`
	HKDFHash       *string `toml:"hkdf-hash"`
	DerivedKeyBits *int    `toml:"derived-key-bits"`
	InputEncoding  *string `toml:"input-encoding"`
	Encoding       *string `toml:"encoding"`
}

// AESKeygen describes generated key material and its container.
type AESKeygen struct {
	Bits           *int    `toml:"bits"`
	KeyFormat      *string `toml:"key-format"`
	ChunkSize      *string `toml:"chunk-size"`
	HKDFHash       *string `toml:"hkdf-hash"`
	DerivedKeyBits *int    `toml:"derived-key-bits"`
	Encoding       *string `toml:"encoding"`
}

// AESKeyConvert leaves the required destination format explicit.
type AESKeyConvert struct {
	From           *string `toml:"from"`
	ChunkSize      *string `toml:"chunk-size"`
	HKDFHash       *string `toml:"hkdf-hash"`
	DerivedKeyBits *int    `toml:"derived-key-bits"`
	InputEncoding  *string `toml:"input-encoding"`
	Encoding       *string `toml:"encoding"`
}

// AESKeyInspect describes key metadata input and output.
type AESKeyInspect struct {
	KeyFormat     *string `toml:"key-format"`
	Format        *string `toml:"format"`
	InputEncoding *string `toml:"input-encoding"`
	Encoding      *string `toml:"encoding"`
}
