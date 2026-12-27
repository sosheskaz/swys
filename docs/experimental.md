# Experimental features

SwYS aims to provide predictable behavior and sensible defaults. These goals
sometimes conflict. Label a feature experimental when its semantics are
unsettled or interoperability with other implementations is incomplete.

Experimental features must meet the same correctness and safety standards as
stable features. Each release must behave as documented for that release.

## What may change

Between releases, an experimental feature may change incompatibly or be
removed. Changes can affect any part of the feature, from flags, defaults,
configuration keys and environment variables to protocol behavior and
output formats, including individual JSON fields.

When the behavior changes, explain the impact in the pull request and update
the guide to show what users need to change in their commands, scripts or
saved settings.

## What stays fixed

- TLS verification stays on by default. Only explicit `--insecure*` flags
  relax it.
- Sensitive-output protections, same-file checks and validation before output
  mutation apply unchanged.
- Credentials and private keys keep their existing handling.

## Configuration

Experimental features may be enabled through configuration keys and
environment variables. Settings introduced for an experimental feature are
themselves experimental. Label them in their descriptions and explain what
happens when users save them as defaults.

Shared settings such as timeouts can apply across transports. Settings
specific to one protocol keep their scope. For example, the saved
`net.connect.alpn` setting applies only to `--tls`. The experimental
`net connect --quic` mode uses `swys-raw/1` unless the caller supplies
`--alpn`.

## Tell users

Mark the feature as experimental in flag help, short and long command
descriptions, guides, configuration descriptions and README examples. Link
to this page from the README. In the owning guide, explain what can change
and what the feature cannot guarantee.

For example, the `net connect` guide explains that if the peer finishes
while SwYS is still reading input or writing the final bytes, SwYS reports
an error because delivery is unconfirmed. It never replays the payload.

## Graduation

Maintainers decide explicitly when a feature is ready to graduate. Consider
whether its behavior has remained stable across releases and whether it has
been tested with an independent implementation where one exists. Remove the
experimental label from all affected interfaces and documentation together.
