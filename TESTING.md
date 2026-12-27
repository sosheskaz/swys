# Testing Policy

This document is normative. Tests protect SwYS's observable cryptographic,
wire-level, and command behavior. Choose focused evidence for the change;
more assertions, fixtures, or coverage do not automatically mean better tests.

## Ground rules

1. **Every material defect has a regression test.** A defect violates an
   established behavior contract; a design flaw or preference change is not
   automatically a defect. Demonstrate that the test fails without the fix
   and passes with it. Name tests after the behavior they protect, not the bug
   number. Existing tests and native validation may be sufficient for pure
   refactors, configuration, and instruction changes.
2. **Coverage is a review signal, not a test quota.** Investigate unexpected
   total and per-package deltas, including nondeterministic execution. Explain
   meaningful losses in the PR; do not add redundant tests just to raise a
   percentage. New behavior and its relevant tests land together.
3. **Failing tests are fixed at the root or escalated.** Never deleted,
   skipped, or loosened to pass. If a test is wrong, the PR that changes it
   must explain why the pinned behavior was wrong.
4. **CI shuffles the test suite.** Every `ci.yml` run includes unit tests
   with `-shuffle=on` and coverage on Ubuntu. The same job uses
   `mise run lint:platforms` to run `go vet` for the amd64 and arm64 targets
   of Linux, macOS, Windows, and FreeBSD.

   PRs run native vet and shuffled tests for affected Windows, macOS and
   FreeBSD targets. CI checks both sides of the PR diff, including removed
   files and old build constraints. It uses Go filename and build rules for
   source and test files. For example, `*_windows_arm64_test.go` selects Windows,
   `darwin || freebsd` selects both systems, and `unix` selects macOS and
   FreeBSD. Changes to a native test workflow select its platforms, and the
   FreeBSD FIFO test script selects FreeBSD.

   For shared files, CI also looks for `runtime.GOOS` and a quoted OS name
   in the same file. This can select extra tests and can miss indirect checks.
   Add the **ci: windows**, **ci: macos** or **ci: freebsd** label to request
   that system's tests immediately and on subsequent pushes. Remove it to stop
   requesting runs on future pushes.

   Same-repository PRs from `release-please--branches--main` into `main`
   run the full native matrix once. CI runs `go vet` and shuffled tests on Linux, macOS,
   and Windows runners for amd64 and arm64 and in a FreeBSD amd64 QEMU VM.
   It enables `-race` once per OS (`linux/amd64`, `darwin/arm64`,
   `windows/amd64`, and `freebsd/amd64`).

   Tests must not depend on execution order or unsynchronized shared state.
   Package-global mutation in a test requires cleanup (`t.Cleanup`) and a
   comment noting the parallelism constraint.

## Assertion style

Use Testify `assert` for independent checks and `require` for prerequisites
whose failure makes later checks invalid. Put expected values before actual
values, and retain useful case context in failure messages. Keep plain Go
checks when they express the condition more clearly.

Preserve the original comparison semantics: error identity, ordering,
nil versus empty values, and exact bytes matter. Prefer `ErrorIs` or `ErrorAs`
to matching error text when testing error identity or type.

Call `require` only from the goroutine running the test or subtest. Collect
worker results through the existing synchronization before asserting on them.
Do not replace deterministic coordination or `testing/synctest` with polling
assertions. Keep assertion work outside timed benchmark loops.

## Choose proportionate tests

Start with the observable contract and a credible failure mode. Each new case
should protect a distinct behavior. Prefer a representative consumer example
plus focused lower-level coverage over repeating the same cases at every layer.
For configuration and instructions, use native syntax, schema, and consumer
checks; do not write tests that merely restate checked-in values.

Use the following surfaces where relevant, not as a mandatory matrix for every
change:

- **Boundary sizes**: select meaningful block, buffer, and stream boundaries,
  including empty or multi-buffer input where those exercise distinct behavior.
- **Malformed inputs**: untrusted truncated, wrong-type, or garbage input must
  not panic or present partial output as complete. Preserve documented streaming
  contracts, including already-authenticated plaintext after later failure.
- **I/O failures**: verify error identity and output lifecycle when the changed
  path reads, writes, flushes, or closes resources. Inject failures at meaningful
  boundaries instead of every possible call count.
- **Command behavior**: exercise public flags, I/O hooks, and cleanup through
  the real command lifecycle. Use `cmd.NewCommand` for root integration and
  external family consumer tests with `cmd/internal/testcmd` for focused cases.

Keep fixtures local and small. Extract a helper when it clarifies repeated
setup, not to build a general test framework. Use tables for cases that share
setup and assertions; avoid cross-products of unrelated dimensions. Add related
tests to an existing file before creating another tiny artifact.

Review failure paths, not only green runs. A failed prerequisite must not lead
to a panic, a blocked channel receive, a leaked worker, or skipped cleanup.
Register cleanup before assertions can terminate the test, and preserve useful
independent checks when continuation is safe. Never place a parent assertion
before the parallel subtests whose results it checks.
For shell tests, verify that failed assertions exit on supported Bash versions;
`set -e` alone is not an assertion mechanism.

Prefer deterministic synchronization to sleeps and polling. Consult the pinned
Go version's documentation for applicable standard-library facilities such as
`testing/synctest` before writing custom timing machinery. Use it for suitable
in-process concurrency, not as a replacement for real OS or network integration.

## Curated help guides

Every public command added to the initialized Cobra tree ships with its
embedded Markdown guide in the same change. The coverage test compares the
command tree and embedded mapping in both directions, so a missing guide and a
stale guide file both fail. Generated public commands, including `help`,
`completion`, and each completion shell, are covered. Aliases resolve through
the command tree and share the canonical guide. Hidden and deprecated commands
are the only standing exclusions; any broader exclusion must be narrow,
documented, and tested.
Root and generated-command guides live in `cmd/guides/`; family guides live in
their owning `cmd/internal/commands/<family>/guides/` directory.

When command behavior changes, update every affected guide example and keep at
least one representative documented workflow executable through the real root
command. Use temporary artifacts and local servers where setup is required.
Select those workflows intentionally; tests never discover and execute
arbitrary Markdown fences.

Rendering tests exercise both plain and rich output. Golden fixtures cover a
root page, an intermediate branch, a leaf, and every supported Markdown
construct. Plain output must contain no SwYS-generated ANSI controls or leaked
heading, emphasis, fence, or link presentation syntax; code punctuation and
visible link destinations remain intact in plain output. Rich links use clickable
labels without duplicate visible URLs, close before unrelated text and at line
boundaries, and do not consume layout columns. Phrase styling includes internal
spaces. Unsupported Markdown is an error and
must never fall back to dumping source.

Command-lifecycle tests cover canonical and alias navigation, invalid and
surplus path components, reference `--help`, writer failures, and isolation
from target command handlers, hooks, stdin, output files, and network work.
Rendering-policy tests cover every direct-terminal, pager, redirect, explicit
override, `NO_COLOR`, and `TERM=dumb` branch independently of the test runner's
terminal. Pager tests use local helper processes and include quoted arguments,
environment inheritance, startup fallback, successful early exit and broken
pipe handling, nonzero exit, and process reaping. Run `mise run test:race` for
changes to pager or subprocess behavior.

## Cryptographic code: adversarial tests come first

Any cryptographic implementation (cipher modes, padding, key handling,
certificate verification, TLS capture) is accompanied by tests that assume
hostile input — written **ahead of** or alongside the implementation, not
retrofitted:

- **Tampering**: for authenticated or signed constructions, flipping bits in
  headers, ciphertext, tags, or associated data must fail cleanly. OpenPGP and
  Tink streams release only authenticated chunks: the failing chunk emits no
  plaintext, but earlier authenticated plaintext may remain. Check the output
  writer and error, including failure of the final authentication tag.
- **Truncation and structure attacks**: truncated headers, ciphertext, and
  final tags; empty input; invalid declared parameters; and trailing packets
  or bytes are explicit table cases.
- **Padding**: for constructions that use padding, invalid, zero-length,
  over-length, and inconsistent variants are rejected without oracle-friendly
  behavioral differences.
- **Known-answer tests**: where an algorithm has published vectors (NIST
  CAVP, RFC test vectors), wire them in as table-driven tests. Vectors are
  the ground truth that separates "round-trips with itself" from "actually
  implements the algorithm" — a round-trip test alone proves nothing about
  correctness.
- **Wrong-key / wrong-format**: OpenPGP and Tink decryption with the wrong key,
  selected wire format, or Tink AAD fails with a clear error. No plaintext from
  an unauthenticated chunk reaches output, and no format fallback occurs.
- **Certificate chains**: expired, name-mismatched, self-signed-in-chain,
  wrong-intermediate, and comma/escaping edge cases in distinguished names
  are regression-pinned behaviors.

## Benchmarks

### What gets benchmarked

A package must carry benchmarks when any of these hold:

- It processes **unbounded or caller-controlled input sizes** (streams,
  files, network payloads) — the crypter and future compression/transport
  layers.
- It sits on a **hot path** where swys's low-allocation goals apply
  (encoding pipelines, formatters invoked per-certificate, buffer
  management).
- It makes a **tunable performance decision** (buffer sizes, pooling) —
  the benchmark is what justifies the tuning, and it exercises the
  production code path, never a copy of it (copies drift).

### How

- Always `-benchmem`. Report `B/op` and `allocs/op`, not just ns/op.
- **Unbounded-input code must demonstrate bounded peak memory**: benchmark
  across a size sweep (e.g. 4KB → 64MB), and measure peak memory separately
  from cumulative `B/op` and `allocs/op`. OpenPGP and Tink streams use bounded
  segments; explain any per-segment allocation that scales with input size.
- Performance claims require evidence: `mise run bench` before and after,
  compared with `benchstat`, numbers included in the PR description. No
  claim without a comparison.
- Profiling is per-package and discovery-driven: `mise run bench:cpu` /
  `bench:mem` find every package containing Benchmark functions
  using Go's build-aware listing — adding benchmarks requires no task or CI
  changes.
- CI runs the full benchmark suite with `-benchtime=1x` on every PR as a
  smoke test: benchmarks are code and rot like code; they must at least
  compile and run.

### CLI startup

```fish
mise run bench -- --package ./cmd --bench '^BenchmarkStartup$' --count 10
```

`CommandTree` builds a fresh Cobra tree. `Execute` includes construction and
execution of a 4 KiB SHA-256 command. Both report Go allocations in process.
`Process` builds one temporary, stripped, CGO-disabled binary outside the timed
loops, runs one untimed version command to absorb first-launch OS checks,
and launches it afresh for each version or hash operation. Compare
`ns/op` (wall time including process creation, I/O and exit) and
`child-cpu-ns/op` (child user plus system CPU time). Process allocation
figures cover only the Go benchmark harness. The filesystem cache may be warm.

The hash cases use isolated user directories with no file, configuration
disabled, an environment override, a typical file and a larger multi-family
file. All check the raw digest, including cases where the only way to select
raw output is through the configuration under test. Compare repeated samples
on a quiet host using `benchstat`. Investigate meaningful regressions with the
in-process profiles below. CI uses a single iteration as a smoke test.

### Tasks and profiles

`bench`, `bench:cpu`, and `bench:mem` accept `--package` (default `./...`),
`--bench` (Go regexp, default all), `--benchtime` (default `1s`), `--count`
(default `1`), and `--package-workers`. Allocation reporting is always enabled.
`--list` lists top-level benchmarks in the selected packages without running
benchmarks; it does not enumerate or filter subbenchmarks using `--bench`.

```fish
mise run bench --help
mise run bench -- --list
mise run bench -- --package ./internal/contextio --bench BenchmarkReader --benchtime 1x
mise run bench:cpu -- --package ./internal/contextio --benchtime 3s
mise run bench:mem -- --package ./internal/contextio --output-dir /tmp/swys-profiles
```

Profiles run sequentially by package and retain the matching test binary under
`.artifacts/bench/<import-path>/<cpu|mem>/`. Tasks print both paths and a usable
`go tool pprof` command. Repeating a profile replaces that package/mode's files;
use separate `--output-dir` values to retain comparisons. `clean:artifacts`
removes the default profile directory. Ordinary benchmark runs retain Go's
package concurrency. Empty selections or a run producing no benchmark results
fail rather than report a successful measurement.

Use direct `mise exec -- go test` for options outside this small interface.
The former native benchmark flag syntax becomes `--benchtime 1x` in task calls;
unit/race/coverage tasks still pass native Go flags through unchanged.

Published cryptographic vectors may contain public example keys and are safe to
commit as algorithm conformance data. Secret or deployment key material is
never fixture data; generate ephemeral private fixtures during test setup.

## Enforcement map

| Policy                                | Enforced by                                                                                                         |
| ------------------------------------- | ------------------------------------------------------------------------------------------------------------------- |
| Unit tests and platform checks        | Ubuntu vets eight targets. Platform changes add the corresponding native tests. `ci: windows`, `ci: macos` and `ci: freebsd` request a system. Release PRs run all OSes. |
| Coverage changes investigated         | CI summary and artifact; sticky comment for same-repository PRs; explain meaningful losses                          |
| Benchmarks don't rot                  | CI benchmark smoke run (`-benchtime=1x`)                                                                            |
| Runnable fuzz targets mutate          | CI discovery-driven smoke campaign (`-fuzztime=100x` per target); weekly and on-demand `explore` in `fuzz.yml`      |
| Vulnerable dependencies               | `govulncheck` per PR + weekly scheduled run                                                                         |
| Config/workflow validity              | lefthook (local + changed-files CI)                                                                                 |
| No secret/deployment keys in fixtures | `.gitignore` patterns and review; provenance-backed published public vector and compatibility keys may be committed |

Run `mise run check` locally before pushing; `mise run test:race` for
anything concurrency-adjacent.

## Fuzzing

Fuzz seed corpora run with ordinary unit and race suites. `test:fuzz` discovers
runnable targets using Go, including platform-specific targets on matching hosts.
It excludes nested worktrees and does not depend on source filenames. Targets run
sequentially; the budget applies separately to each target, not the whole campaign.

The default `smoke` preset uses `100x` per target. `explore` uses `30s` per target;
`--fuzztime` overrides either with a positive duration or iteration count. Smoke
catches harness rot and shallow regressions; it is not a thorough fuzz campaign.
Go may also spend time building, loading seeds, or minimizing a discovered failure.

```fish
mise run test:fuzz --help
mise run test:fuzz -- --list
mise run test:fuzz
mise run test:fuzz -- --package ./internal/pemstrict --target FuzzDecode --preset explore
mise run test:fuzz -- --package ./internal/pemstrict --fuzztime 500x --fuzz-workers 2
```

`--target` is an exact name; use `--package` to disambiguate targets with the same
name. Invalid options, empty selections, build failures, and failing targets
return nonzero. For advanced Go options, use `mise exec -- go test` directly.

### Worker controls

Package concurrency (`-p`) and fuzz subprocess concurrency (`-parallel`) are
separate. Leave both unset to use Go's defaults, based on `GOMAXPROCS`; these are
not a single total worker budget. CI leaves fuzz and package concurrency at Go's
defaults.

- `SWYS_TEST_PACKAGE_WORKERS` supplies the package/build concurrency default for
  unit, race, coverage, fuzz, and benchmark tasks.
- Fuzz/benchmark `--package-workers` overrides that environment default.
- Unit/race/coverage tasks retain native flags, such as
  `mise run test:unit -- -p 2 -run TestName`; explicit `-p` wins.
- `SWYS_FUZZ_WORKERS` supplies fuzz concurrency; `--fuzz-workers` overrides it.
  Neither changes ordinary tests' within-package `-parallel` setting.

Worker counts must be positive integers. Limit them explicitly when running
expensive targets or several campaigns concurrently.

The artifact reader target exercises contiguous and one-byte reads at generated
size limits, verifies the single-byte overflow probe does not over-read, and
requires partial read failures to preserve their error identity without
returning buffered artifact bytes.

These targets bound generated input sizes and check key identity, certificate
order and DER preservation, and base64url acceptance against the standard library
(including one-byte reads). The bounded AES wire target encrypts a generated
plaintext as OpenPGP or Tink with a generated chunk or segment size, applies at
most one truncation, extension, byte flip, swap of two whole segments, or
replacement, and decrypts through the command's preparation and copy steps. A
success must return exactly the plaintext, and a failure may leave only a
plaintext prefix. The untampered stream must decrypt; truncation, trailing
bytes, and any change to authenticated bytes, including the OpenPGP final tag,
must fail. A replacement, or a flip in an OpenPGP packet's tag or length
octets, need not fail, since reframing can change those bytes without changing
the authenticated body. Decryption errors must not contain the key. A fixed
random seed makes each input's ciphertext reproducible. Unit tests separately
pin the chunk at which a failure stops releasing plaintext. Parser round trips
cover successfully parsed artifacts; they do not prove rejection of every invalid
input. The ALPN target
uses an independently structured delimiter oracle to check ordered opaque
protocol bytes, empty elements, surrounding Unicode whitespace, and the TLS
one-byte length boundary. The network diagnostic target pins the escaping of
peer-controlled SNI against an independent rune-by-rune reference escaper:
printable runes pass through, the short forms and the `\xNN`, `\uNNNN`, and
`\UNNNNNNNN` escapes match Go's own spelling down to hex-digit case, and bytes
outside a valid encoding keep their own value. Output must also remain one
printable line and recover its exact original bytes through Go string
unquoting, but those invariants hold for any `strconv.Quote` body; exact
equality with the reference is what a later implementation cannot weaken.
Deterministic client and listener tests require negotiated ALPN diagnostics to
apply the same escaping.

Peer-supplied certificate DER is driven through parsing and the JSON formatter.
Successful renders must survive a decode: the serial parses back as hex to the
same integer, the signature and SPKI base64-decode to the same bytes, and both
fingerprints match an independently derived colon-hex encoding. Chain
verification is pinned to an explicit root pool and `CurrentTime` because the
fuzzing engine assumes targets are deterministic.

The HTTP response head and trace targets render peer-controlled header names,
header values, request targets, and negotiated TLS metadata. Neither may leave
its line: output stays valid UTF-8 with no raw control characters, the head
occupies exactly one line per emitted header value between its status line and
blank separator, and every trace line classifies as a numbered hop summary or
one of that hop's declared fields in order. Names and values already made of
printable runes must render verbatim, which pins content without restating the
escaper. Trace hops are built from generated timestamps rather than wall-clock
time. The trace target renders the textual summary. Captured certificates also
appear as JSON lines in text traces; unit tests check those lines, while the
certificate target checks certificate JSON formatting.

The gRPC and Connect completion targets assemble command lines from a fixed
vocabulary of argument groups (discovery flags, request sources, TLS and
credential flags including stdin dashes, protosets, headers, formats, encodings,
timeouts, and output paths), a target, and the word being completed. Each input
runs against fresh local plaintext and TLS fixtures that count a connection when
they accept it, before reading it, so a client that observed any server reaction
was already counted. Completion must never call an application method, read
stdin, or create its output file, must stay off the network while a TLS or
credential file is stdin, and must follow the documented `-d` quiet rules. The
line is then executed with the completed word filled in: if completion contacted
a fixture or offered a schema-derived word, including a partial `SERVICE/`
prefix, execution must not fail before reaching one. A valid fill stands in for
partial words, and up to three final words are executed as offered. Conversely,
when the line executes successfully with a fill that extends the typed prefix
and no documented quiet rule applies, completion must offer that fill, or for
`-d` a template that itself executes successfully, so stricter completion cannot
silently stop completing and a stray word cannot pass for a template. A
completion that ran for at least half of its own two-second cap owes no word,
because production deliberately offers nothing once the cap passes. Completion
must also leave an existing file named by `-o` byte-for-byte unchanged. The `-d`
word is also typed as `-d`, `--data=`, and the clusters `-vd` and `-vd=`, and
the `--describe` fill is a service because completion reflects lazily, listing
services before loading their files. The oracle is execution itself rather than
a list of invalid combinations, so an execution check that completion does not
share fails the target. Lines with a stdin TLS or credential file are checked
against the rules only, because execution would read that file. Connect lines
without a URL omit positional words, which would otherwise name a remote host.
Request bodies the harness supplies (fills, stdin, and request files) follow the
line's Connect `--input-encoding`, and the supplied CA file follows
`--ca-encoding`, so their contents never cause a rejection; literal `-d` entries
stay as typed, so an encoding mismatch there is an invalid line that completion
must not complete. The vocabulary leaves out credentials whose rejection depends
on their content, such as an unset `--auth-bearer-env` variable, because
completion deliberately does not read credential values. Timeouts in the
vocabulary are invalid or long: a valid timeout that expired before connecting
would look like an early rejection. Each input byte selects through a fixed
modulus larger than its list and inputs naming an unassigned code are skipped,
so appending vocabulary entries never reinterprets a recorded input; reordering
them would.

The asymmetric formatting targets preserve exact fingerprint byte ordering.
`FuzzEscapeDiagnosticValue` requires the escaper's output to remain valid UTF-8
and free of non-printing runes. Printable diagnostic values are preserved,
while escaping is idempotent. Quotes and backslashes pass through unescaped, so
only values without them must recover their exact original bytes through Go
string unquoting; bytes outside a valid encoding thereby keep their own value
and stay distinct from a literal U+FFFD.

The byte-encoding targets compare every distinct registered encoder and decoder
with the standard library, including arbitrary binary input, independently
varied incremental writes and wrapped lines, one-byte reads, invalid-input
prefixes, and source errors returned with data. Decoder failures may expose the
prefix produced by the corresponding streaming standard-library decoder.

The OpenSSH targets seed generated keys and exercise decoded private envelopes
and public-entry framing. Successful parses must preserve key identity through
canonical serialization; trailing envelope bytes, extra public entries, and
malformed lines must be rejected. Deterministic mutations additionally check
duplicated public/private fields, Ed25519 seed consistency, ECDSA type labels,
and private-block alignment. The strict PEM target checks successful first-block
decoding against `encoding/pem`, exact suffix preservation, unchanged input and
failure returns, and that a decoded block never originates at a later BEGIN
line. Because `encoding/pem` skips malformed blocks, it cannot witness
strictness on its own: malformed first blocks are framed in four shapes — a body
byte outside the base64 alphabet, a missing END line, an END line naming another
type, and truncation after the BEGIN line — each followed by a generated number
of valid blocks, and must be rejected instead of skipped. When trailing blocks
are present the target first witnesses that `encoding/pem` does decode one of
them, so the rejection shows a skip was refused rather than that there was
nothing to skip to.

The relay targets check that both directions preserve their exact bytes across
generated chunk sizes and that the connection is closed once. Half close is a
generated dimension rather than a fixed argument: because `Relay` races the two
directions and only the input-first ordering reaches the half-close decision,
the fixture holds the peer direction open until `CloseWrite` runs. That forces
the ordering, so the target requires exactly one half close when it is asked
for and none when it is not. A failed input copy returns before that decision,
so its target requires no half close under either setting.

The Darwin attribute-response target, built only on darwin, re-derives
acceptance from the response bytes instead of merely checking for panics: the
header must be present, the reported size must be at least the header and no
larger than the buffer, and the returned-attributes bit must be set. Accepted
responses return exactly the common-attribute word the buffer carries; rejected
ones return zero and a malformed-response error.

Keep minimized failures in the package's `testdata/fuzz/<target>` directory after
reviewing their contents. Never add real private keys or deployment data.
