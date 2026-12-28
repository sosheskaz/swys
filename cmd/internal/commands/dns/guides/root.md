# Resolve DNS names and records

Resolve common names through the operating system or query DNS servers directly. The system resolver is the default for ordinary A, AAAA, and PTR lookups.

Use --output to save the lookup result and --mode to select file permissions. DNS reads its query from command arguments, so an explicit --input is an error.

The --timeout (-t) option sets one deadline for the whole lookup and defaults to ten seconds. Zero disables the lookup timeout.

Use **swys config set dns.timeout 3s** to override the shared **network.timeout** default for DNS. A configured **dns.port** applies to direct UDP and TCP servers without an explicit port. It leaves system lookups and the standard encrypted DNS ports unchanged. Choose **dns.resolver** to change the default resolver mode.

Human reports default to **text**, with restrained styling on supported terminals. **--format plain** keeps the same layout without generated ANSI controls. **--style auto|rich|plain** overrides human text styling; the plain format takes precedence. Values remain intact and use terminal wrapping. File and encoded output default to plain presentation.


## Use the system resolver

```sh
swys dns example.com
swys dns 2001:db8::10 --reverse
```

## Query a DNS server directly

The server must be reachable over the selected protocol. Prefix each server with @. Servers may appear anywhere among the name and optional type arguments. A selected endpoint or port uses direct DNS and exposes packet-level response details.

```sh
swys dns @1.1.1.1 example.com AAAA
swys dns example.com MX @tcp://1.1.1.1 --select values
swys dns example.com @1.1.1.1 AAAA @8.8.8.8
```

SwYS queries all explicit servers in parallel. Each server has until the same deadline to respond. SwYS reports answers and errors in argument order, with a label for each successful response. If a server fails, successful answers are still printed and the command exits with an error identifying the failed server. If every server fails, an existing output file is preserved.

Direct UDP retries a truncated response over TCP. A system lookup may follow operating-system search, hosts-file, or resolver policy that direct DNS bypasses.

Direct replies must echo the question's name, type and class. Name matching preserves label boundaries and ignores differences in ASCII letter case.

## Use encrypted DNS

Use a provider that supports the selected protocol. Replace resolver.example with its hostname and use the provider's DNS query path for HTTPS.

```sh
swys dns @tls://resolver.example example.com AAAA
swys dns @quic://resolver.example example.com A
swys dns @https://resolver.example/dns-query example.com A --select values
```

**@quic://** selects native DNS over QUIC (DoQ) on UDP port 853 by default.
DoQ uses the **doq** application protocol and cannot use port 53. It connects
directly without an HTTP proxy or fallback to another protocol. SwYS pads
DoQ queries to a multiple of 128 bytes using EDNS(0) and requests padded
responses. For DNS over HTTPS using QUIC, select **@https://** with
**--http 3**. HTTP options apply only to HTTPS endpoints.

DoQ and HTTP/3 start with a 1200-byte UDP payload to leave room for IPv4
or IPv6 headers on constrained paths. To test a known path, use
**--quic-initial-packet-size 1252** (1200–1452 bytes, excluding UDP and IP
headers). Too large a value can prevent the handshake. Path MTU discovery
can increase the size after setup. **dns.quic-initial-packet-size** overrides
**network.quic-initial-packet-size** for DoQ and the QUIC attempts of direct
HTTPS resolvers using **3** or **fullauto**. The flag requires at least one
such resolver. Other resolvers ignore the setting.

To test the QUIC handshake without sending a DNS query to the resolver,
replace resolver.example and the port with your endpoint. Use **doq** for
native DoQ and the default **h3** for DNS over HTTP/3.

```sh
swys cert connect --quic --alpn doq resolver.example:853
swys cert connect --quic resolver.example:443
```

For an unsuccessful HTTP response, DNS-over-HTTPS reports the numeric status code.

TLS certificates and hostnames are verified by default. **--ca roots.pem** selects a custom PEM trust bundle; **--system-ca** adds system roots to that bundle. **--cert client.pem --key client-key.pem** supplies a client identity when the resolver requires one. These files must already exist. **--insecure-no-verify** allows a resolver certificate or hostname that fails verification, even alongside **--ca**; **--insecure** enables every insecure allowance. Shared TLS options apply to all endpoints and require every endpoint to be encrypted; the insecure allowances are the exception and have no effect on plaintext endpoints or the system resolver. Explicitly selecting the system resolver excludes other direct DNS options.

## Select the HTTP version for DNS over HTTPS

**--http auto** negotiates HTTP/2 or HTTP/1.1 over TCP by default. **--http fullauto** races QUIC against TCP for each direct HTTPS resolver and sends the DNS query only over the winning connection. Choose **--http 1.1**, **--http 2**, or **--http 3** to require that version.

Replace resolver.example with a DNS-over-HTTPS provider that supports HTTP/3 on the chosen path.

```sh
swys dns @https://resolver.example/dns-query example.com --http 3
```

Set **dns.http** to override **network.http**. HTTP defaults apply only to HTTPS endpoints, even in a mixed lookup. An explicit **--http** requires at least one HTTPS endpoint. Detailed results show the negotiated HTTP version for each successful HTTPS lookup, including **http_version** in JSON.

With **fullauto**, **--http3-dns-hint** or **dns.http3-dns-hint** allows a
direct DNS HTTPS query for the resolver hostname and port only. The query
never includes the name you are asking the resolver to look up. It can bypass
split DNS or VPN policy, so **network.http3-dns-hint** does not enable it.
A matching h3 advertisement can give QUIC up to 100 ms to connect first.

DNS over HTTPS rejects redirects. Standard HTTP proxy environment variables apply. With a proxy, **fullauto** stays on TCP and **3** fails. SwYS verifies an HTTPS proxy's hostname with system roots. Resolver trust overrides and client certificates apply only to the resolver.

## Choose output

Answer TTLs are in seconds. For DNS-over-HTTPS, the reported TTL is the remaining lifetime after subtracting the HTTP Age. Expired answers have a TTL of zero.

The default selection, **result**, includes the resolver, response details when available, and answers. Choose **--select values** for answer values alone. The default **--format text** prints readable lines. **--format json** always prints an object: **result** uses a results array containing one entry per successful resolver, even for a single resolver; **values** uses a values array. **--select values** concatenates answer values in resolver argument order without server labels. An empty values selection prints no text bytes or a JSON object with an empty values array. TXT values retain DNS zone-file quoting and escaping. JSON strings write raw C1 and bidirectional formatting controls, such as those in DNS names, as \u escapes; decoding the JSON yields the original values.

```text
{"results": [{"resolver": "dns", "server": "1.1.1.1:53", ...}]}
{"values": ["192.0.2.10", "192.0.2.20"]}
```

The result entry above is abbreviated; full entries retain the response details and answers.

**--encoding** (or **-e**) transforms the complete formatted output, including its final newline. The default **raw** encoding leaves it unchanged. For example, encode the JSON values object as Base64:

```sh
swys dns @1.1.1.1 example.com TXT --select values --format json --encoding base64
```

Unsupported output encodings and invalid **--mode** values are rejected before a DNS query. **--mode** requires **--output**.

## Use encoded TLS credentials

For DNS over TLS, QUIC, or HTTPS, --ca takes a nonempty trust bundle path or - for stdin. The --cert and --key options supply a matching client identity together. Each source has an independent raw-default companion: --ca-encoding, --cert-encoding, and --key-encoding. These decode the outer source bytes before certificate or key parsing. --encoding still selects lookup output encoding.

With a Base64-encoded CA bundle for a local encrypted resolver already running:

```sh
swys dns @https://localhost:8443/dns-query example.test --ca ca.pem.b64 --ca-encoding base64
```

An exact - selects original stdin for one credential; ./- names a file. DNS has no payload stdin, so one credential may use it. Multiple credential stdin sources are rejected before reading. An explicit companion flag requires its corresponding source, and TLS controls require an encrypted endpoint.

## Compose selected answers

Hash the formatted answer values, including their final newlines, when you need a digest for comparison:

```sh
swys dns example.com A --select values | swys hash sha256
```

## Related command

Use HTTP when the task is an application request rather than a name lookup.

```sh
swys help http
swys dns --help
```
