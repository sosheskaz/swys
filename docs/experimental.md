# Experimental features

SwYS aims for the least surprising behavior, which is usually also the default
users most likely want. Label a feature experimental when those aims diverge
and the right semantics are not settled yet, or when interoperability with
other implementations is still incomplete.

Experimental does not relax correctness. Each release of an experimental
feature must behave exactly as that release documents, including any
deliberate deviation from a protocol specification. What may change between
releases is the documented contract itself.

## What may change

- Defaults and protocol choices, such as ALPN names, stream use, negotiation
  and shutdown behavior.
- Flag names, accepted combinations and output, including JSON fields.
- Whether the feature graduates, changes shape or is removed.

## What stays fixed

Experimental features meet the same bar as stable ones:

- TLS verification stays on by default. Only explicit `--insecure*` flags
  relax it.
- Sensitive-output protections, same-file checks and validation before output
  mutation apply unchanged.
- Credentials and private keys keep their existing handling.

## Tell users

Mark the feature everywhere a reader can discover it: flag help, the command's
short and long descriptions, guides, configuration descriptions and README
examples. The README links this page. In the owning guide, say that the
feature may change in any release and state what it does not guarantee. For
example, the `net connect` guide explains that `--quic` reports an error when
the peer finishes before delivery is confirmed, and never replays the payload.

Select experimental behavior explicitly on each invocation. Do not add a
configuration key or environment variable that enables it. Saved settings that
apply to every transport, such as timeouts, may still apply. A saved setting
for a stable protocol must not change the experimental one, and its
description says so. For example, the saved `net.connect.alpn` applies only to
TLS, so `net connect --quic` keeps its own `swys-raw/1` default.

## Release changes

Pull request titles drive the [release process](releasing.md), so use the
usual Conventional Commit types and experimental changes appear in the release
notes. Use `fix` only to restore documented behavior. Any change to the
documented contract is a `feat`, including an incompatible one, so it never
ships in a patch release. Do not mark an incompatible experimental change with
`!` or a `BREAKING CHANGE` footer. Instead, name the feature as experimental in
the pull request, whose title and body become the squash commit, and say what
users must change.

Graduate a feature with a `feat` change that removes every label, once its
semantics have held without incompatible changes across releases and it has
been exercised against an independent peer implementation, where one exists.
After graduation, mark incompatible changes as breaking under Conventional
Commits.
