# Inspect a TLS server's certificates

Retrieve certificates from a TLS endpoint, inspect their details, or export their complete PEM bytes. The default **text** format displays detailed leaf metadata, validity dates, fingerprints, and certificate verification. **--format json|pem** selects structured JSON or complete PEM bytes.

Human reports default to **text**, with restrained styling on supported terminals. **--format plain** keeps the same layout without generated ANSI controls. **--style auto|rich|plain** overrides human text styling; the plain format takes precedence. Values remain intact and use terminal wrapping. File and encoded output default to plain presentation.


## Inspect a reachable endpoint

The endpoint must be reachable and speak TLS. Replace example.com:443 with your server:

```sh
swys cert connect example.com:443
```

The --connect-timeout (-c) option bounds connection setup, including the TLS handshake over TCP or QUIC. Its built-in default is ten seconds. Zero disables the setup deadline. Use **cert.connect.connect-timeout** for this command or **network.connect-timeout** for outbound connections in general.

## Inspect a QUIC endpoint

**--quic** uses UDP and TLS 1.3. SwYS offers the HTTP/3 protocol **h3** by
default and closes the connection after the handshake without sending an
application request. The saved **cert.connect.alpn** setting applies only to
TCP. A failed QUIC handshake ends the inspection.

Use **--quic-initial-packet-size 1252** to test a larger first datagram.
The range is 1200 to 1452 bytes of UDP payload, excluding IP and UDP
headers. The 1200-byte default leaves room for those headers on constrained
IPv4 and IPv6 paths. A larger value can prevent the handshake. Path MTU
discovery can increase the size later. The
**cert.connect.quic-initial-packet-size** setting
overrides **network.quic-initial-packet-size** only with **--quic**.

If HTTP/3 fails, test QUIC connectivity to the same host and port.
Replace example.com:443 with your server.

```sh
swys cert connect example.com:443 --quic
```

On a handshake timeout, SwYS reports whether it saw a QUIC response.
If there was none, the server may not offer QUIC or UDP may be blocked.

Use **--alpn** to inspect a different QUIC application protocol. This example
requires a DNS over QUIC server listening on UDP port 853.

```sh
swys cert connect resolver.example:853 --quic --alpn doq
```

## Export a certificate or CA

Use --output to save the retrieved certificates and --mode to select file permissions. This operation reads the server's certificates, so an explicit --input is an error.

```sh
swys cert connect example.com:443 -f pem -o server.pem
swys cert connect example.com:443 --select chain -f pem -o issuers.pem
swys cert connect example.com:443 --select root -f pem -e base64
```

To inspect an encoded export with the offline certificate reader:

```sh
swys cert connect example.com:443 --select leaf -f pem -e base64 | swys cert inspect --input-encoding base64 --format json
```

The encoded exports produce standard, padded Base64 of the complete PEM, including its delimiters and newlines. Verification diagnostics go to stderr, separately from the exported bytes.

**--select** (or **-s**) chooses the certificate material. **leaf** selects the first certificate; **chain** selects supplied certificates after the leaf; **fullchain** selects all supplied certificates in their original order. These selections never silently append a missing root. An empty selection is an error.

**root** prefers CA trust anchors from verified chains, including roots the peer omitted. Multiple roots are deduplicated and sorted by SHA-256 fingerprint. If verification fails, SwYS can still export a supplied self-signed CA when the supplied leaf-first certificate signatures and CA signing constraints connect the leaf to it. A missing root or an unrelated self-signed certificate produces an error.

A non-negative integer selects one certificate from a complete, unambiguous chain in root-to-leaf order: **0** is the root, **1** is the next certificate toward the leaf, and **n-1** is the leaf for a chain of **n** certificates. SwYS uses a verified chain when available, otherwise a complete supplied signature chain. Missing roots, multiple distinct verified paths, and out-of-range indexes are errors; named selections retain their behavior.

```sh
swys cert connect example.com:443 --select 0 -f pem -e base64
```

## Inspect details or use JSON

The public-key fingerprint is the SHA-256 digest of the certificate's encoded
SubjectPublicKeyInfo. JSON also includes those bytes in **public_key_base64**.

```sh
swys cert connect example.com:443 --select fullchain -f text
swys cert connect example.com:443 --select root -f json
```

For JSON reports over TCP or QUIC, use a server that offers TLS and HTTP/3
on port 443.

```sh
swys cert connect example.com:443 -f json
swys cert connect example.com:443 --quic -f json -o peer.json
```

Each report includes the requested **endpoint**, the **transport** (tcp or
quic), the effective **selection**, and a **certificates** array. When
**complete** is true, the array contains complete **pem** strings, certificate
metadata, and **source** values identifying peer-supplied material or a
certificate obtained from a verified chain.

Retrieval can succeed even when **verification.verified** is false. The
**verification** object describes the original leaf regardless of selection.
Its **chains** contain leaf-to-anchor SHA-256 fingerprints. SwYS does not
install trust anchors. PEM export succeeds with a diagnostic when extraction
succeeds but verification fails.

To see failure reports, choose a local port with no TCP or UDP listener.

```sh
swys cert connect 127.0.0.1:8443 -f json
swys cert connect 127.0.0.1:8443 --quic -c 2s -f json -o peer.json
```

If resolution, connection, or certificate retrieval fails, **complete** is
false, **error** describes the failure, **certificates** is empty, and
**verification** is absent. SwYS writes this report to stdout even with
**--output**, leaving the file untouched or absent. It also prints a
diagnostic to stderr and exits with a nonzero status. Invalid arguments,
selection errors, and formatting failures produce no connection report and
leave an existing output file untouched.

**--encoding** wraps the entire report, including its final newline. Raw C1
and bidirectional formatting controls in JSON strings, such as peer
certificate names, are written as \u escapes. Decoding the JSON yields the
original values.

## Verify against a private CA

Verification uses the system trust store by default. **--ca** takes a nonempty PEM or DER file path or - for stdin. Use **--ca-data** for literal certificate content. Custom anchors replace the system roots unless **--system-ca** is also set, and **--ca-encoding** decodes their outer bytes. Prepare the CA file before connecting:

```sh
swys cert connect localhost:8443 --ca ca.pem -f json
swys cert connect localhost:8443 --ca ca.pem --select root -f pem -o root.pem
```

Trust anchors change only the verification report and the **root** and numeric selections that build on verified chains. Retrieval still succeeds when verification fails.

## Choose the server name

Servers that host several names choose a certificate from the TLS server name indication (SNI). SNI defaults to the endpoint host. **--servername** sends another name, and verification checks the leaf against that same name. **--no-servername** omits SNI, and verification falls back to the endpoint host.

```sh
swys cert connect 192.0.2.10:443 --servername www.example.com
swys cert connect example.com:443 --no-servername -f json
```

TLS never sends an IP address as SNI, so an IP endpoint without **--servername** also omits it.

## Shape the handshake

Servers can also choose a certificate from the offered application protocols, TLS versions, or client identity. **--alpn** offers a comma-separated list of ALPN protocols. TCP offers none by default. QUIC requires a nonempty list. **--tls-min** and **--tls-max** bound the offered versions to 1.0, 1.1, 1.2, or 1.3. TCP offers TLS 1.2 and 1.3 by default. Lower versions are legacy. **--cert** and **--key** (**-k**) present a client certificate chain and sign with its private key, which never leaves SwYS; each reads a PEM file or - for stdin, and **--cert-encoding** and **--key-encoding** decode their outer bytes. Because inspection does not require a trusted server, SwYS presents that certificate to whichever server answers, before and regardless of verification.

```sh
swys cert connect example.com:443 --alpn acme-tls/1
swys cert connect example.com:443 --tls-max 1.2 -f json
```

Prepare client.pem and client.key before presenting a client identity:

```sh
swys cert connect mtls.example.com:443 --cert client.pem --key client.key
```

Over TLS 1.2, a server that requires client authentication rejects the handshake without **--cert** and **--key**. Over TLS 1.3, the client finishes its handshake before the server checks the client certificate, so inspection can succeed without one.

## Connect to a specific address

**--resolve** HOST:PORT:ADDRESS[,ADDRESS] connects to numeric addresses instead of resolving HOST; repeat it to add rules. SNI and verification still use the endpoint host, or the --servername value, so you can inspect what one server behind a load balancer presents for the public name:

```sh
swys cert connect www.example.com:443 --resolve www.example.com:443:192.0.2.10
```

Addresses are tried in order within the --connect-timeout (-c) budget. Unlike net connect, cert connect does not retry a refused connection.

## Reference

```sh
swys help cert inspect
swys cert connect --help
```
