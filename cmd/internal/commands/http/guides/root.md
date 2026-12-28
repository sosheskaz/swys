# Make an HTTP request

Send an HTTP request and write the response body to stdout. URLs without a scheme default to HTTPS. With built-in defaults a bare URL uses GET and does not consume stdin.

Use **swys config set http.timeout 30s** to set the whole-request timeout
or **SWYS_HTTP_TIMEOUT** to override it. A configured **http.method** applies
to requests without a selected body. A body still implies POST unless you
pass **--method**. Explicit body sources take precedence over **http.stdin**.
A configured **http.format** applies only when the selected output supports it.
**global.format** applies only to **--select response**.

Response selection accepts **--format text|plain|json**. Text styles status and header names on supported terminals; plain uses the same wire-like layout without generated ANSI. Header names sort deterministically and repeated values keep their order. Body bytes remain unchanged after the blank separator. **--style auto|rich|plain** also controls grouped trace diagnostics; **--format plain** takes precedence. The default body selection stays raw bytes.

## Read a resource

```sh
swys http https://example.com
swys http example.com --select response
```

## Choose an HTTP version

The **http** command and its **rest** alias share the **http.http** setting.
It inherits **network.http**. **SWYS_NETWORK_HTTP** overrides both file settings.
Use **--no-config** to ignore file and environment defaults.
The built-in **auto** sends HTTP/1.1 over cleartext and negotiates HTTP/2 or
HTTP/1.1 over HTTPS. Choosing **1.1**, **2** or **3** requires that version
for every request, including redirects. Use **--select response** to see
the version returned by the server.

Use **swys config set http.http 2** to save a default. **SWYS_HTTP_HTTP**
overrides the file, and **--http** overrides both. Pass **--http auto** to
use automatic negotiation for one request.

Over HTTPS, **--http 2** requires the server to negotiate h2 via ALPN.

```sh
swys rest --http 1.1 example.com --select response
swys http --http 2 https://example.com --trace
```

Over cleartext, **--http 2** sends HTTP/2 immediately (prior knowledge). This example requires a server that accepts cleartext HTTP/2 on localhost:8080. An HTTP forward proxy cannot be used.

```sh
swys http --http 2 http://localhost:8080
```

## Try HTTP/3

Use **--http 3** to require HTTP/3 over QUIC. This needs a direct HTTPS connection and UDP access to the destination port. If a proxy applies, SwYS returns an error. Use NO_PROXY for hosts you intend to reach directly. HTTP/3 never falls back to TCP, and auto never probes QUIC.

```sh
swys rest --http 3 https://example.com --select response --trace
```

SwYS starts QUIC with 1200 bytes of UDP payload so that the first packet
fits more tunnels over both IPv4 and IPv6. IP and UDP headers add to that
size. To test a known path with **--http 3** or **--http fullauto**, try
**--quic-initial-packet-size 1252**. A larger value can prevent the
handshake from completing. The range is 1200–1452 bytes. Path MTU
discovery can raise the packet size after the handshake. The flag requires a
direct HTTPS route or a **fullauto** request that can follow a redirect to one.
With redirects disabled, cleartext and proxied routes ignore saved packet sizes.

If **--http 3** fails, test the QUIC handshake without sending an HTTP
request. Replace example.com:443 with the same host and port.

```sh
swys cert connect --quic example.com:443
```

Success means the QUIC handshake completed with **h3**. Check the
certificate verification result separately. For a TCP-only comparison,
use **--http auto**. With **--http fullauto**, TCP can succeed even if
QUIC fails. Add **--trace** to see the attempts and the selected transport.

## Negotiate across QUIC and TCP

Use **--http fullauto** to try HTTP/3 alongside HTTP/2 and HTTP/1.1 on direct
HTTPS connections. Cleartext and proxied requests keep the **auto** behavior.

```sh
swys rest --http fullauto https://example.com --select response --trace
```

SwYS sends the request on the first connection to complete its TLS handshake.
Each handshake can present a configured client certificate. SwYS reuses the
winning connection when possible and races again for each new direct HTTPS
origin on redirects. A request failure never triggers a retry on the other
transport.

By default, both handshakes start together. Add **--http3-dns-hint** to query
the configured DNS servers directly for an HTTPS record while resolving the
hostname. This extra query can bypass split DNS or VPN policy. SwYS
skips this extra query for IP addresses, matching **--resolve** rules,
single-label names, and names ending in **.local** or **.localhost**.

If a record advertises **h3** for the same host and port by the time addresses
are ready, QUIC gets up to 100 ms to connect before TCP starts. A QUIC failure
starts TCP immediately. Use **--trace** to see whether SwYS queried DNS for
a hint and whether QUIC got a head start.

To enable hints for HTTP and Connect RPC, set **network.http3-dns-hint**.
For HTTP and its **rest** alias alone, override the shared file setting.

```sh
swys config set http.http3-dns-hint true
```

**SWYS_NETWORK_HTTP3_DNS_HINT** takes precedence over both file settings.
Set **SWYS_HTTP_HTTP3_DNS_HINT=false** to opt out for HTTP and **rest**,
or use **--http3-dns-hint=false** to disable the query for one invocation.

With **fullauto** or **3**, if DNS returns both IPv6 and IPv4 addresses, SwYS
tries the preferred family first and starts the other after at most 250 ms
if needed. Explicit **--resolve** addresses are tried in the order given.

## Send a body

An explicit body implies POST unless --method (-X) selects another method. Body selection includes --data (even an empty value), --json (-j), --input (-i), form/file fields, and --stdin always. The --stdin auto or never policy alone leaves a bare request as GET.

Use --file name=path for a multipart field backed by a regular file. To stream a named pipe as the request body, use --input.

The --json (-j) flag supplies the body and content type.

```sh
swys http https://api.example.test/items --json '{"name":"demo"}'
```

Use an explicit method to override POST, including GET, HEAD, or a custom method whose spelling SwYS preserves. For example, replace a resource with literal bytes:

```sh
swys http https://api.example.test/items -X PUT -d 'literal body'
```

The --connect-timeout (-c) option bounds connection setup and TLS handshaking, with a ten-second default. The --timeout (-t) option bounds the whole request, including a wait for upload input and the response transfer. Zero, the default, disables the whole-request timeout.

For HTTP/3, **--connect-timeout 0** removes the SwYS setup deadline. SwYS sends keep-alive packets while waiting for a quiet server. If the peer stops responding to those packets, QUIC can still time out even with **--timeout 0**.

SwYS follows redirects by default. A 307 or 308 preserves the current method and body. If that hop still needs a body streamed from stdin, SwYS writes the redirect response and returns an error. Once a 301, 302, or 303 drops the body, later redirects continue without it. File and multipart uploads reopen their files only for a replay. Use --follow=false to return the first response.

Tracing writes connection and timing diagnostics to stderr, leaving ordinary body output on stdout.
If a TLS handshake does not complete, the trace shows how long it ran and omits
the verification result. TLS verification is enabled by default. Use custom
trust settings for private services instead of disabling verification when possible. --insecure-no-verify lets a request proceed when the certificate or hostname fails verification, and --trace still reports the result, including against --ca. --insecure enables every insecure carve-out, including cleartext credentials.

## Authenticate

If a URL cannot be parsed, the diagnostic omits the URL and any embedded
credentials.

--auth-bearer-file, --auth-bearer-env, and --auth-bearer send the token alone as Authorization: Bearer. The matching --auth-basic forms take USER:PASSWORD and send Basic credentials. Prefer the file and environment forms; literal values are visible to other local users in process listings and shell history. One trailing line ending is removed from a credential file.

```sh
swys http https://api.example.test/items --auth-bearer-file token.txt
swys http https://api.example.test/items --auth-basic-env API_CREDENTIALS
```

These flags own the Authorization header, so an Authorization --header (-H) or credentials in the URL are rejected alongside them. Sending a flag-supplied credential over HTTP requires --insecure-cleartext-auth or --insecure. An exact - reads the credential file from stdin when no body or TLS credential owns it.

Redirects forward the original Authorization header only to the original host or its subdomains. Once a redirect leaves HTTPS, SwYS omits Authorization and URL credentials for the rest of the chain. This also protects Authorization supplied with --header (-H).

## Compose the response

Hash the response body without saving it first:

```sh
swys http https://example.com/download | swys hash sha256
```

The default selection is body, and its default format is raw bytes. Select response to include status and headers; its default text format places a blank line before the body. The --format json option works with either selection and stores body bytes as base64 without interpreting application JSON. Its strings write raw C1 and bidirectional formatting controls from the status or headers as \u escapes; decoding the JSON yields the original values. The --encoding option transforms the complete stdout stream in every supported format. A HEAD request has an empty body by default; select response to see its headers. The --trace option always writes diagnostics to stderr.

With **--format json**, a failed request appears in the report’s **error**
field and once in the final stderr diagnostic. **complete** is false when
there is no response or the body is truncated. A fully read 404 response
has **complete** set to true and still fails the command by default.
Use **--fail=false** to accept HTTP error statuses.

## Use encoded TLS credentials

--ca takes a nonempty trust bundle path or - for stdin. Use --cert and --key together to supply a matching client identity. --ca-encoding, --cert-encoding, and --key-encoding independently decode outer credential bytes and default to raw. --input-encoding decodes request bytes; --encoding encodes response output. Credential decoding does not select HTTPS or change verification.

With a local HTTPS service running and an encoded CA bundle:

```sh
swys http https://localhost:8443 --ca ca.pem.b64 --ca-encoding base64
```

An exact - selects original stdin for one credential; ./- names a file. Only one source may own stdin. Request bodies own it with --input -, --json @-, --stdin always, or an automatic non-GET/HEAD request reading non-terminal stdin. A literal or file body, form fields, or --stdin never can leave stdin available for a credential. --data @- is literal text. For example, with the same local service accepting POST requests:

```sh
swys http https://localhost:8443 -X POST --data '@-' --ca - --ca-encoding base64 < ca.pem.b64
```

TLS credentials also apply to HTTPS redirects from an initial HTTP URL. Explicit companion flags require their corresponding source; conflicting stdin sources fail before reads or requests.

Standard HTTP proxy environment variables apply. SwYS verifies an HTTPS proxy's hostname with system roots. The server name override, custom roots, client identity, and insecure verification flags apply only to the destination server.

For raw application bytes over a transport, use the network family.

```sh
swys help net connect
swys http --help
```
