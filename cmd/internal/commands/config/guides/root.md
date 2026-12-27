# Configure SwYS defaults

SwYS reads one user TOML file and recognizes an environment variable for every
configurable default. Run **config path** to locate the file and **config list**
to discover the keys. Use **config list --overrides** to see just the keys
set in the file or environment. No file is required for normal use.

If you know the flag, start with the command's **--help**. For example,
find **--connect-timeout** in **swys http --help**. Its **Config** line shows
the key for that flag, including any shared default. The help footer explains
how each key names its environment variable. Use
**swys config get http.connect-timeout --explain** to see the variable and
which value wins.

## Set a shared timeout and an exception

Run this example in a fresh directory. Use **--config** to keep these changes
in demo.toml while experimenting.

```sh
swys --config ./demo.toml config set network.timeout 30s
swys --config ./demo.toml config set http.timeout 2m
swys --config ./demo.toml config get http.timeout --explain
swys --config ./demo.toml config validate
```

The first write creates the file if needed. Each new setting gets a comment
describing its purpose. To make a temporary change without writing a file, try
**SWYS_HTTP_TIMEOUT** in your environment.

To change several settings together or repair a broken file, run
**swys config edit**. Save the private draft and exit the editor to
validate your changes and apply them together.

## Understand precedence

An explicit CLI flag wins. Next come the command and shared environment
variables, then the command and shared file settings, then the built-in default.
For example, SWYS_NETWORK_TIMEOUT overrides http.timeout in the file. Use
**--no-config** to ignore the file and generated environment overrides for an
invocation.

- **network.http** selects auto, fullauto, 1.1, 2 or 3. On direct HTTPS,
  **fullauto** races QUIC (HTTP/3) against TCP with TLS (HTTP/2 or HTTP/1.1).
  Both handshakes can present a client certificate. Only the winner carries
  the request. Proxied requests stay on TCP. Use **http.http** for an exception
  shared by **http** and **rest**. Use **dns.http** for DNS over HTTPS and
  **crpc.http** for Connect RPC, including remote completion.
- **network.http3-dns-hint** allows direct HTTPS record lookups in **fullauto** for HTTP and Connect RPC. They can bypass split DNS or VPN policy. DNS over HTTPS requires a separate **dns.http3-dns-hint** opt-in. Completion never requests hints.
- **network.quic-initial-packet-size** sets the initial outbound QUIC UDP
  payload in bytes (1200–1452). The 1200-byte default leaves room for
  IPv4 or IPv6 and UDP headers on constrained paths. Larger values can
  prevent the handshake. Path MTU discovery can increase the size later.
  Set **SWYS_NETWORK_QUIC_INITIAL_PACKET_SIZE** for a temporary override
  or **http.quic-initial-packet-size** for an HTTP-specific default.
  The same key under **crpc**, **dns**, **cert.connect** and experimental
  **net.connect** applies only to QUIC clients. It never selects QUIC
  or affects **net listen**.
- **network.timeout** sets the whole-operation timeout for DNS, HTTP, gRPC and Connect RPC.
- **network.connect-timeout** sets outbound connection setup timeouts for HTTP, Connect RPC, net connect and cert connect.
- **global.format** selects text, plain or json for structured reports and RPC discovery. HTTP bodies, RPC calls and templates keep their own formats.
- **global.encoding** transforms all output on commands with **--encoding**, including downloads, reports and key files. Choosing raw also changes hash output from hex to binary.
- **global.input-encoding** decodes main input on commands with **--input-encoding**. Dedicated certificate and key decoders stay independent.
- **global.verbose** enables or disables stderr diagnostics on commands with **--verbose**.
- **rpc.max-message-size** limits each gRPC protobuf or Connect RPC JSON message in bytes.
- **global.style** sets the presentation policy. Command-specific keys follow the canonical command name and long flag name.

The file supplies reusable defaults. Keep credentials and payloads out of it.
Choose output paths, password encryption costs and any verification exceptions
explicitly for each command.
Command help shows built-in defaults.

## Inspect or remove a setting

```sh
swys --config ./demo.toml config list --format json
swys --config ./demo.toml config unset http.timeout
swys --config ./demo.toml config get http.timeout
swys config --help
```
