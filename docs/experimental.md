# Experimental features

Label a feature experimental when its meaning of correctness is still
negotiable: SwYS deliberately trades strict protocol correctness for utility,
or the right semantics are not yet settled. An experimental feature's flags,
semantics and output may change in any release. Its security and safety
guarantees may not.

## What may change

- Protocol choices and defaults, such as ALPN names, stream use, negotiation
  and shutdown behavior.
- Flag names, accepted combinations and output, including JSON fields.
- Whether the feature graduates, changes shape or is removed.

## What stays fixed

Experimental features meet the same safety bar as stable ones:

- TLS verification stays on by default. Only explicit `--insecure*` flags
  relax it.
- Sensitive-output protections, same-file checks and validation before output
  mutation apply unchanged.
- Credentials and private keys keep their existing handling.

## Label and document the trade-off

Mark the feature everywhere a reader can discover it: flag help, the command's
short and long descriptions, the owning guides and README examples. In the
owning guide, state what the feature does not guarantee and how it reports a
result it cannot confirm. For example, `net connect --quic` reports an error
when the peer finishes before delivery is confirmed, and never replays the
payload.

Select experimental behavior explicitly on each invocation. Do not add a
configuration key or environment variable that enables it. Saved settings that
apply to every transport, such as timeouts, may still apply. A saved setting
for a stable protocol must not change the experimental one. For example, the
saved `net.connect.alpn` applies only to TLS, so `net connect --quic` keeps its
own `swys-raw/1` default.

## Graduate a feature

Remove the label when the feature's semantics have held without
incompatible changes across releases and it has been exercised against an
independent peer implementation, where one exists. Graduation is a
user-visible change. Update every labeled surface in the same pull request.
