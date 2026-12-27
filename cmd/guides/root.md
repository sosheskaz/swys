# Getting started with SwYS

Use SwYS to inspect network services, exchange bytes, and work with keys and certificates. Commands are organized by task, with predictable stdin, stdout, and file options where those operations make sense.

Human reports default to **--format text**. **--format plain** uses the same readable layout without generated ANSI controls. **--style auto|rich|plain** controls human output on stdout and stderr independently; plain format takes precedence. Auto styling requires a supported terminal, no nonempty NO_COLOR, and no TERM=dumb. Redirected, file, and encoded stdout defaults to plain. Reports use available terminal columns and preserve values for terminal wrapping. Rich help wraps prose to at most 80 columns; plain help never adds wrapping. Help keeps its pager behavior; its **--rich** and **--plain** switches override shared styling.

## Start with the task

- **dns** resolves names or asks a particular DNS server.
- **grpc** discovers services and invokes unary RPC methods.
- **crpc** calls Connect RPC services with JSON and optional HTTP/1.1 transport.
- **http** makes an HTTP request and writes its response body.
- **net** sends or receives raw bytes over TCP, TLS, UDP, or experimental QUIC.
- **cert** manages certificates and asymmetric keys for test identities.
- **aes** generates keys and encrypts or decrypts messages.
- **hash** computes a digest of a file or stdin for comparison.
- **config** shows where defaults come from and edits your TOML file.

## Check your defaults

Run **swys http --help** and find **--connect-timeout**. Under the built-in
default, **Config** names the TOML key. The help footer explains how each key
names its environment variable. Check the effective value and learn how to
change it.

```sh
swys config path
swys config get http.connect-timeout --explain
swys help config
```

Explicit flags take priority over environment variables, then the file, then built-in defaults. Within each source, command settings take priority over shared settings. For example, SWYS_HTTP_TIMEOUT overrides SWYS_NETWORK_TIMEOUT. Use **swys config list** to find the supported keys and variable names.

Use **--config PATH** to select a file for one invocation or SWYS_CONFIG to select one for a session. The flag takes priority. Use **--no-config** to skip the file and setting variables when reproducing an example with built-in defaults.

## Try an offline workflow

Use a fresh local directory. Create a key and a certificate for a local test service, then inspect their metadata without printing the private material.

```sh
umask 077
swys cert keygen > private.pem
swys cert key-inspect < private.pem
swys cert create --key private.pem --dns localhost > localhost.pem
swys cert inspect < localhost.pem
```

The certificate names the identity; the private key proves possession of it. Keep the key private. This self-signed certificate is for explicit local testing, not automatic trust by other clients.

## Compose commands with pipes

Export the certificate as PEM and compute a digest of those exact bytes. Both commands work offline with the certificate created above.

```sh
swys cert inspect --format pem < localhost.pem | swys hash sha256
```

This hashes the exported PEM bytes, including their line breaks. A digest identifies bytes for comparison; it does not establish trust in the certificate.

## Follow the command hierarchy

Most families use a noun followed by an operation. Net connect and net listen
use TCP by default. Select UDP with --udp, TLS with --tls, or experimental
QUIC with --quic. DNS, gRPC, Connect RPC, and HTTP accept their target directly.

Key-file options use --key (-k). AES also accepts literal base64 keys with --key-base64. Use --version (-V) for the version and --verbose (-v) where verbosity is supported. Request data uses --data (-d); network duplex uses the long --duplex flag.

Setup timeouts use --connect-timeout (-c), whole-operation timeouts use --timeout (-t) where supported, and response draining uses --wait (-w). Certificate selection uses --select (-s); HTTP JSON request bodies use --json (-j).

Commands that process bytes commonly read stdin and write stdout. Use the input and output flags to select files where those flags apply. An exact - selects the configured stdin or stdout. Use ./- to name a file literally called -.

When a command reads a regular file through --input or stdin, --output must select a different file. This includes stdin opened by the shell. HTTP also checks each --file field=path attachment and --json @path body before writing the response.

## Choose your next step

```sh
swys help net
swys help cert inspect
swys help config
swys --help
```
