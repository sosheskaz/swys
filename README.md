# SwYS

[![CI](https://github.com/sosheskaz/swys/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/sosheskaz/swys/actions/workflows/ci.yml)

**A sysadmin's Swiss Army knife.** SwYS brings networking, protocols, keys,
certificates, and cryptography into one Go CLI. Use it to inspect an endpoint,
resolve a name, exchange bytes, or prepare a local test identity.

| Task                                                                | Command family           |
| ------------------------------------------------------------------- | ------------------------ |
| Connect or listen over TCP, TLS, UDP, or experimental QUIC          | `swys net`               |
| Resolve DNS, including DNS over TLS, HTTPS or QUIC                  | `swys dns`               |
| Make HTTP requests or discover and call unary gRPC methods          | `swys http`, `swys grpc` |
| Inspect, create, and verify certificates; work with asymmetric keys | `swys cert`              |
| Encrypt/decrypt OpenPGP or Tink streams; manage AES keys            | `swys aes`               |
| Compute streaming checksums                                         | `swys hash`              |
| [Inspect or change defaults](#configure-defaults)                     | `swys config`            |

## Install

[Release archives](https://github.com/sosheskaz/swys/releases/latest) are available
for macOS, Linux, Windows, and FreeBSD on arm64 and amd64. SwYS is pre-1.0;
interfaces may change between releases.

### Install a release with mise

[Install and activate mise for your shell](https://mise.jdx.dev/getting-started.html),
then install SwYS globally using its [GitHub backend](https://mise.jdx.dev/dev-tools/backends/github.html):

<!-- x-release-please-start-version -->
```sh
mise use --global github:sosheskaz/swys@0.5.2
swys --version
```
<!-- x-release-please-end -->

Mise selects the release archive for your platform and makes `swys` available
on `PATH` in an activated shell. Set up SwYS completion separately below.
Use `@latest` to select the newest release allowed by your mise release-age
policy; an explicit version also works while a new release is inside that
waiting period.

### Install with Homebrew

```sh
brew install --cask sosheskaz/tap/swys
swys --version
```

Installation is verified on macOS arm64. The cask installs Bash, Zsh, and Fish
completions. On macOS it removes the
binary's quarantine attribute; the binary is not Developer ID signed or
notarized. See [Homebrew distribution](docs/homebrew.md) for details.

### Build from source

With [mise](https://mise.jdx.dev) installed:

```sh
git clone https://github.com/sosheskaz/swys.git
cd swys
mise trust
mise install
mise run build:dev
./swys --help
```

The build writes `swys` into the checkout. Put it on your `PATH`, or replace
`swys` with `./swys` in the examples below. Runtime use does not require mise.

### Shell completion

Once `swys` is on `PATH`, run the setup for your shell. These instructions work
with mise or a source build. The Homebrew cask installs them automatically.
Open a new shell after setup, and regenerate the files after upgrading SwYS.

<details>
<summary>Fish</summary>

Run in Fish; it loads files from its user completion directory automatically:

```fish
mkdir -p "$__fish_config_dir/completions"
swys completion fish -o "$__fish_config_dir/completions/swys.fish"
```

</details>

<details>
<summary>Zsh</summary>

```zsh
mkdir -p "${XDG_CONFIG_HOME:-$HOME/.config}/zsh/completions"
swys completion zsh -o "${XDG_CONFIG_HOME:-$HOME/.config}/zsh/completions/_swys"
```

Add to your `.zshrc`. If your shell framework already runs `compinit`, add only
the `fpath` line before that initialization:

```zsh
fpath=("${XDG_CONFIG_HOME:-$HOME/.config}/zsh/completions" $fpath)
autoload -Uz compinit
compinit
```

</details>

<details>
<summary>Bash</summary>

First [install and initialize bash-completion](https://github.com/scop/bash-completion#installation)
for your Bash version, then generate the SwYS script:

```bash
mkdir -p "${XDG_CONFIG_HOME:-$HOME/.config}/bash/completions"
swys completion bash -o "${XDG_CONFIG_HOME:-$HOME/.config}/bash/completions/swys.bash"
```

Add to `~/.bashrc` after bash-completion initialization. On macOS, ensure your
`~/.bash_profile` sources `~/.bashrc` for login shells:

```bash
source "${XDG_CONFIG_HOME:-$HOME/.config}/bash/completions/swys.bash"
```

</details>

For one-session setup and PowerShell instructions, run `swys help completion`.

## Use with coding agents

**Skill support is available starting with [v0.2.0](https://github.com/sosheskaz/swys/releases/tag/v0.2.0).**
`v0.1.0` predates `swys skill`; install `v0.2.0` or later to use it.

SwYS provides one portable [Agent Skills](https://agentskills.io) package for
Codex, Claude Code, GitHub Copilot, and compatible agents. Its small discovery
entry loads the complete instructions with `swys skill`, so guidance comes from
the executable the agent actually runs. It does not install or upgrade SwYS.

With a GitHub CLI that provides `gh skill` (the repository pins 2.102.0), install
the discovery entry from the release tag corresponding to `swys --version`.

<!-- x-release-please-start-version -->
For `v0.5.2`:

```sh
gh skill install sosheskaz/swys swys --pin v0.5.2 --agent codex --scope user
gh skill install sosheskaz/swys swys --pin v0.5.2 --agent claude-code --scope user
gh skill install sosheskaz/swys swys --pin v0.5.2 --agent github-copilot --scope user
```
<!-- x-release-please-end -->

Choose the command for your agent. Use `--scope project` for a project-local
installation. `gh skill` tracks the source and supports managed updates; pinning
keeps the discovery entry at the selected tag. The runtime instructions still
come from your installed binary. See [`gh skill install`](https://cli.github.com/manual/gh_skill_install)
and [`gh skill update`](https://cli.github.com/manual/gh_skill_update) for version
and update behavior. GitHub currently labels `gh skill` preview.

For offline setup or agents without an installer, create the destination
directory and export a complete skill:

```sh
mkdir -p .agents/skills/swys
swys skill -o .agents/skills/swys/SKILL.md
```

That is the project-local directory used by Codex and several other agents;
choose your agent's supported skill directory when different. This command can
replace an existing file. Saved exports check build identity and refresh their
instructions from the CLI when needed; regenerate them after upgrading SwYS.
`swys skill` prints raw Markdown without paging or styling. Run `swys help skill`
for the export guide. Provider-specific plugin wrappers are not included.

## Find your way around

Start with an embedded guide, narrow to a command family, then pick an operation:

```sh
swys help
swys help cert
swys help cert connect
swys cert connect --help
```

Guides explain tasks and include examples. `--help` lists arguments, flags, and
built-in defaults. `swys cert help connect` also opens the connection guide.
Guides ship in the binary, so help works without a checkout or network access.

Commands that process bytes generally read stdin and write stdout. Use `-i`
to read a file and `-o` to save output with SwYS's file-permission handling;
`--mode` explicitly selects output permissions. Use pipes to compose operations.
Selection, format, and encoding are separate controls: choose what to output,
how to represent it, and how to encode the resulting bytes. Each command's
guide explains the available choices.

## Configure defaults

Use `swys config path` to locate the user file and `swys config list` to
discover settings and their environment variables. Run
`swys config list --overrides` to see just the keys set in the file or
environment. A shared key appears once, even when many commands inherit it.

Try these commands in a fresh directory to see how HTTP inherits a shared
timeout.

```sh
swys --config ./demo.toml config set network.timeout 30s
swys --config ./demo.toml config set http.timeout 2m
swys --config ./demo.toml config list --overrides
swys --config ./demo.toml config validate
swys --config ./demo.toml config get http.timeout --explain
```

With no environment overrides, `--explain` shows why the HTTP timeout is
`2m` and which values take precedence.

```text
http.timeout = 2m
Whole request timeout, including upload and response (0 disables).
    Environment  SWYS_HTTP_TIMEOUT
    Source       file http.timeout

  Sources in priority order
    file http.timeout     2m
    file network.timeout  30s
    built-in              0s
```

Remove the HTTP override to inherit the shared timeout.

```sh
swys --config ./demo.toml config unset http.timeout
swys --config ./demo.toml config get http.timeout --explain
```

The second lookup shows `http.timeout = 30s` with `file network.timeout`
as its source.

`set` creates the file if needed and adds a description above each new setting.
Updates preserve surrounding comments and formatting. Inserting a key into a
one-line inline table expands it using TOML 1.1. `unset` removes the setting
and its unchanged generated description. Edits follow an existing symlink
to its target and leave the link intact.

Run `swys config edit` to edit several settings or repair a broken file.
SwYS opens a private draft using `VISUAL`, then `EDITOR`, falling back to
`vi` on Unix or `notepad.exe` on Windows. Use a command that waits for you
to close the document, such as `code --wait`. On exit, SwYS validates the
draft before replacing the file. If validation fails in a terminal, press
Enter to reopen the same draft. To finish later, answer `n` and use the
printed `swys config edit --resume PATH` command. It opens a private copy
and keeps the backup.

Reads never take the writer lock. `set` and `unset` always lock, and `edit`
holds the lock throughout the editor session by default. An empty lock file
stays beside the target between writes. Use `swys config edit --lock=false`
to let other writers proceed while the editor is open, or set
`config.edit.lock` or `SWYS_CONFIG_EDIT_LOCK` to change the default.
SwYS always locks the final conflict check and save. A waiting writer
prints one notice to stderr. Press Ctrl-C to cancel the wait.

You can also edit the TOML directly. Use the canonical command path as the
table name and the long flag name as the key.

```toml
[global]
style = "plain"
format = "json"
verbose = false

[rpc]
max-message-size = 16777216

[network]
timeout = "30s"
connect-timeout = "5s"

[http]
http = "auto"
timeout = "2m"
follow = false

[net.connect]
wait = "15s"
```

Set `network.http` or `SWYS_NETWORK_HTTP` to select a shared HTTP version.
Use `http.http` to override the shared file setting for `swys http` and
`swys rest`. Use a quoted string in TOML
(`"auto"`, `"fullauto"`, `"1.1"`, `"2"` or `"3"`).
`SWYS_HTTP_HTTP` overrides the file, and `--http` overrides both. The built-in
`auto` never tries QUIC. Opt in with `--http fullauto` to race HTTP/3 against
HTTP/2 or HTTP/1.1 on direct HTTPS connections. Both handshakes start together
by default. Both handshakes may present a client certificate. SwYS sends the
request only on the winning connection and does not replay an application
failure over the other protocol. A configured proxy keeps `fullauto` on TCP.
An explicit `3` requires direct HTTPS.

Connect RPC inherits the same selection. Override it with `crpc.http` or
`SWYS_CRPC_HTTP`. Bidirectional streams and remote reflection require HTTP/2
or HTTP/3. A server can accept a handshake and still reject the RPC. Use
`--verbose` to see the negotiated protocol. Shell completion can use remote
reflection, including QUIC, before you run the command. Local descriptor
discovery stays offline. The separate `grpc` command uses grpc-go and ignores
these HTTP settings.

In `fullauto`, use `--http3-dns-hint` to give QUIC a head start if an HTTPS
record advertises HTTP/3. In the config file, `http.http3-dns-hint` and
`crpc.http3-dns-hint` override `network.http3-dns-hint` for their respective
commands. `SWYS_NETWORK_HTTP3_DNS_HINT` takes precedence over all three file
settings. If it enables hints, set `SWYS_HTTP_HTTP3_DNS_HINT=false` or
`SWYS_CRPC_HTTP3_DNS_HINT=false` to opt out for that command.

DNS over HTTPS requires its own opt-in with `dns.http3-dns-hint` or the flag.
It queries only the resolver hostname and port. Remote completion never
issues hints.
This extra query goes directly to configured DNS servers and may bypass split
DNS or VPN policy. SwYS skips it for IP addresses, matching `--resolve` rules,
single-label names, and names ending in `.local` or `.localhost`.

Use `global.format` or `SWYS_GLOBAL_FORMAT` to choose `text`, `plain` or
`json` for structured reports and RPC discovery. For example,
`swys config set dns.format plain` overrides the file preference for DNS.
HTTP body output, RPC calls and templates keep their command defaults.
Use the command-specific format for special outputs such as PEM or JSONL.

`global.encoding` transforms the complete output of commands that support
`--encoding`, including JSON, downloads and files containing generated keys.
For example, `global.encoding = "raw"` also changes the default hex output
of hashes to binary. `global.input-encoding` decodes the main input on commands
with `--input-encoding`. Dedicated flags such as `--ca-encoding` and
`--key-encoding` have independent defaults.

`global.verbose` controls diagnostics on commands with `--verbose`.
`rpc.max-message-size` limits each gRPC protobuf or Connect RPC JSON message
in bytes. Each shared setting has its own environment variable, such as
`SWYS_GLOBAL_ENCODING` or `SWYS_RPC_MAX_MESSAGE_SIZE`.

For an HTTP request, `--timeout` wins over `SWYS_HTTP_TIMEOUT`, then
`SWYS_NETWORK_TIMEOUT`, then `http.timeout`, then `network.timeout`, then the
built-in default. Generate environment names by adding `SWYS_`, uppercasing,
and replacing dots and hyphens with underscores. For example,
`net.connect.connect-timeout` becomes `SWYS_NET_CONNECT_CONNECT_TIMEOUT`.

`network.timeout` covers whole HTTP requests, DNS lookups and RPC calls.
`network.connect-timeout` covers outbound connection setup where supported.
Listener deadlines, reflection timeouts and response waits have their own
settings. A default applies only when relevant. For example, `dns.port`
alone leaves system resolution in place.

SwYS uses one regular file of up to 4 MiB. On Unix, including macOS, it uses
`$XDG_CONFIG_HOME/swys/config.toml` when that directory variable is absolute,
otherwise `~/.config/swys/config.toml`. Windows uses
`%AppData%\swys\config.toml`. SwYS skips a missing default file and never
searches the working directory. `--config PATH` takes priority over
`SWYS_CONFIG`. An explicitly selected file must exist unless you create it
with `config set` or `config edit`.

Malformed TOML, unknown keys and incorrect types can block normal commands.
Run `swys config validate` to check all settings, including values that an
individual command may never use. Use `--no-config` to ignore the file and
generated setting variables for one invocation. Keep credentials, input and
output paths, password commands and insecure overrides out of the file.
Password encryption costs (`--kdf-memory`, `--kdf-passes` and
`--kdf-parallelism`) can only be changed by explicit command-line flags.
Run `swys help config` for the configuration guide.

## Useful tasks

These examples assume built-in defaults. Add `--no-config` to each invocation
to isolate it from your settings. Use a scratch directory with fresh output paths.

### Create and inspect a local TLS identity

```sh
swys cert keygen -o server-key.pem
swys cert create --key server-key.pem --dns localhost -o server.pem
swys cert verify -i server.pem --ca server.pem --hostname localhost
swys cert inspect -i server.pem --format json -o certificate.json
swys cert match --cert server.pem --key server-key.pem
```

Keep the key private. The explicit `--ca` trusts this self-signed certificate
for that verification; SwYS does not install trust anchors.

### Inspect a server's presented certificate

Replace the endpoint with your TLS server:

```sh
swys cert connect api.example.test:443 --format pem -o peer.pem
swys cert inspect -i peer.pem --format text
```

To save an available root CA as Base64-wrapped PEM:

```sh
swys cert connect api.example.test:443 --select root -f pem -e base64 -o ca.pem.b64
```

Root export needs a verified chain or a supplied chain ending in a self-signed
CA; an untrusted leaf alone is insufficient. Check the separate verification
result: exporting a certificate can succeed even when the peer is not trusted.

Use `swys cert connect example.com:443 --quic` with a QUIC service to
inspect its TLS 1.3 certificate chain without sending an HTTP request. The
default ALPN is `h3`. To inspect a DNS over QUIC server, specify its address
and `--alpn doq`. Inspection never falls back to TCP.

### Compare DNS answers

```sh
swys dns example.com
swys dns @1.1.1.1 example.com MX --select values
```

The first lookup uses the system resolver. The second queries the named server
directly. The endpoint scheme selects the DNS protocol.

| Endpoint and flags | Protocol | Default connection |
|---|---|---|
| `@tls://resolver.example` | DNS over TLS | TLS over TCP 853 |
| `@https://resolver.example/dns-query --http 2` | DNS over HTTPS | HTTP/2 over TCP 443 |
| `@https://resolver.example/dns-query --http 3` | DNS over HTTPS | HTTP/3 over QUIC on UDP 443 |
| `@quic://resolver.example` | DNS over QUIC | Native QUIC on UDP 853 |

Native DNS over QUIC uses ALPN `doq` and a dedicated stream for the DNS
message. HTTP/3 uses ALPN `h3` and sends an HTTP POST to the provider's path.
A server may support either or both. `--http fullauto` always keeps an HTTPS
resolver on HTTPS. It never switches to native DNS over QUIC.

For DNS over HTTPS, use `--http` to choose a version. For example, with a
resolver that supports HTTP/3, replace the hostname and path below.

```sh
swys dns @https://resolver.example/dns-query example.com --http 3
```

Set `dns.http` to override `network.http` for HTTPS resolvers. In mixed lookups
only the HTTPS endpoints use this setting. Detailed results show the HTTP
version. Use `--select values` for answers alone.

### Exchange bytes over verified TLS

Use the localhost certificate and key created above. In one terminal:

```sh
printf 'hello from server\n' | swys net listen --tls --cert server.pem --key server-key.pem localhost:8443
```

In a second terminal, trust that certificate and send the other half of the exchange:

```sh
printf 'hello from client\n' | swys net connect --tls --ca server.pem localhost:8443
```

Each terminal prints the bytes received from its peer. For raw TCP, omit
`--tls` and the credential flags. For one datagram exchange, use `--udp`
instead of those TLS options.

### Pipe bytes over QUIC (experimental)

In the directory with the localhost certificate and key created above, start
a receive-only listener in the first terminal.

```sh
swys net listen --quic localhost:9443 --recv-only --cert server.pem --key server-key.pem
```

From a second terminal in the same directory, send a message.

```sh
printf 'hello over QUIC\n' | swys net connect --quic localhost:9443 --ca server.pem
```

The listener prints the message. Both commands use a single bidirectional
stream over UDP. They negotiate `swys-raw/1` by default and add no framing to
your bytes. To use another protocol name, set `--alpn` on both ends. See
`swys help net listen` for stream setup and shutdown behavior.

QUIC support is experimental, so its flags and behavior may change in any
release. See [experimental features](docs/experimental.md) for what that
covers and what stays fixed.

### Encrypt a file

Given a file named `notes.txt`, generate a fresh key and round-trip its contents:

```sh
swys aes keygen -o aes.key
swys aes encrypt --key aes.key -i notes.txt -o notes.pgp
swys aes decrypt --key aes.key -i notes.pgp -o recovered.txt
```

Keep `aes.key` private. The default format is OpenPGP RFC 9580 AES-GCM; the AES
guides cover passwords and Tink streams. Decryption authenticates chunks as it
streams; a later error can leave earlier verified plaintext in the output.

### Hash an HTTP response without saving it

```sh
swys http https://example.com | swys hash sha256
```

Only response bytes enter the hash; HTTP trace diagnostics stay on stderr.

## Development

Go applications can use `cmd.NewCommand()` to build independent execution
trees and release them after use. Each tree reads user defaults on execution.
Use `cmd.NewCommandWithoutConfig()` to ignore ambient settings while allowing
an explicit `--config PATH`. Embedders that previously used `cmd.NewCommand()`
to serve shell completion requests or to look up custom flag
callbacks should switch those calls to `cmd.NewCommandWithCompletions()`.
Cobra retains each opted-in tree for the lifetime of the process. The SwYS
binary enables registration when a shell requests completions. A long-running
service can invoke the binary in a subprocess for each independent completion
request to bound that lifetime.

[mise](https://mise.jdx.dev) pins the toolchain in
[`.config/mise/config.toml`](.config/mise/config.toml). Run `mise tasks` to
discover the build and validation tasks, and `mise run check` for the standard
local checks.

See the [repository layout](AGENTS.md#project-and-layout),
[testing guide](TESTING.md), [help authoring standard](docs/help-authoring.md),
and [command output contract](docs/command-output.md) when contributing.
