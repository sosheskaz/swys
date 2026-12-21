# Verify a certificate chain

Validate a leaf-first certificate chain for trust, time, purpose, and an optional DNS name or IP address. Extra certificates in the input and **--intermediates** are untrusted chain material; they do not become trust anchors.

Human reports default to **text**, with restrained styling on supported terminals. **--format plain** keeps the same layout without generated ANSI controls. **--style auto|rich|plain** overrides human text styling; the plain format takes precedence. Values remain intact and use terminal wrapping. File and encoded output default to plain presentation.


## Verify offline with a private trust root

Create a disposable local authority and a certificate for api.example.test. The authority signs the leaf; no trust store is modified.

```sh
swys cert keygen --output root-key.pem
swys cert create --ca --key root-key.pem --subject 'CN=Local Test CA' --output root.pem
swys cert keygen --output server-key.pem
swys cert create --key server-key.pem --dns api.example.test --issuer-cert root.pem --issuer-key root-key.pem --output chain.pem
swys cert verify --input chain.pem --ca root.pem --hostname api.example.test
```

Keep both private keys local. The later examples assume chain.pem and root.pem are the corresponding certificate and trust anchor; use a hostname present in your certificate.

The main input is a contiguous leaf-first chain. Each certificate after the leaf must be the valid issuer of the preceding certificate. A verified path must start with those exact certificates in the supplied order, even when two issuers share a name and public key. Invalid order produces a **verified: false** report and a nonzero exit status. SwYS reports that all pieces are correct but ordered incorrectly only when cryptographic verification proves that diagnosis.

Use **--intermediates intermediates.pem** as an untrusted issuer pool to supply additional issuers, for example when the main input contains only the leaf. This pool can extend a contiguous partial chain, but it does not repair invalid order or gaps between certificates already included in the main input.

**--ca** takes a nonempty trust anchor file path or - for stdin. **--ca-data** accepts literal certificate content. Choose one source. Custom trust anchors replace system roots unless **--system-ca** is also set. Neither choice modifies your trust store.

## Verify using certificate strings from JSON

If response.json contains base64 of a PEM certificate chain in **certificate** and base64 of its CA PEM in **ca**, extract the values with jq:

```sh
jq -r '.certificate' response.json |
  swys cert verify --input-encoding base64 \
    --ca-data "$(jq -r '.ca' response.json)" --ca-encoding base64
```

Adjust the field names to match your response. The chain uses stdin; the CA is an argument, so no intermediate certificate files are needed. **--ca-data** also accepts raw PEM with the default **--ca-encoding raw**. Empty literal content is rejected, and a literal **-** is data rather than a request to read stdin.

## Read CA certificates from a file or stdin

To read trust anchors from standard input while the chain comes from a file:

```sh
cat root.pem | swys cert verify --input chain.pem --ca - --hostname api.example.test
```

Standard input has one owner. When **--ca -** or **--intermediates -** is used, the certificate chain must come from a file through **--input**; the default chain input and **--input -** are rejected.

**--input-encoding** decodes only the main certificate chain. **--ca-encoding** decodes **--ca** or **--ca-data**, and **--intermediates-encoding** independently decodes its selected source. Both default to raw and support raw, hex, base64 (also b64), base64url, and base32. These describe outer byte encoding; PEM's internal Base64 needs no outer codec. A companion codec requires a nonempty corresponding source; invalid selections fail before reading artifacts or opening output.

For a base64-wrapped chain file in chain.pem.b64:

```sh
cat root.pem | swys cert verify --input chain.pem.b64 --input-encoding base64 --ca - --hostname api.example.test
```

To independently decode the main chain and CA stdin, prepare encoded copies of the artifacts created above:

```sh
swys cert inspect --input chain.pem --format pem --encoding base64 --output chain.pem.b64
swys cert inspect --input root.pem --format pem --encoding hex --output root.pem.hex
swys cert verify --input chain.pem.b64 --input-encoding base64 --ca - --ca-encoding hex --hostname api.example.test < root.pem.hex
```

**--intermediates -** reads untrusted intermediate certificates from stdin. The main chain must come from a file, and **--ca** must use a file or system roots. For the same local identity, the issuer can also be supplied to the untrusted pool while root.pem remains the explicit trust anchor:

```sh
swys cert verify --input chain.pem --ca root.pem --intermediates - --hostname api.example.test < root.pem
```

An exact **-** selects stdin; **./-** names a literal file.

Check that the issued certificate also belongs to the intended key:

```sh
swys cert match --cert chain.pem --key server-key.pem --format json
```

To check the leaf identity, pass a DNS name or IP address with **--hostname**. An empty hostname is rejected. SwYS checks server authentication by default. Only an explicit **--purpose** flag can change that check. Use **--purpose client** for a client certificate or **--purpose any** to accept any extended key usage. Use **--at** with an RFC 3339 timestamp for reproducible checks.

With a client certificate in client.pem and its untrusted issuer in issuer.pem:

```sh
swys cert verify --input client.pem --intermediates issuer.pem --ca root.pem --purpose client --at 2026-01-01T00:00:00Z --format json
```

The public-key fingerprint is the SHA-256 digest of the leaf certificate's
encoded SubjectPublicKeyInfo, including when verification fails.

JSON reports write raw C1 and bidirectional formatting controls in their strings, such as a **--hostname** value repeated in **details**, as \u escapes; decoding the JSON yields the original values.

Use **--encoding base64** (or **-e base64**) to encode the entire report, including its final newline, for transport. The default **raw** encoding leaves the selected text or JSON format unchanged.

```sh
swys cert verify --input chain.pem --ca root.pem --hostname api.example.test --format json --encoding base64 --output report.b64
```

A readable certificate that fails verification produces a report with **verified: false** and a nonzero exit status.

For offline verification, supply trust anchors with **--ca** or **--ca-data**, omit **--system-ca**, and provide any missing issuers with **--intermediates**. Verification then uses the supplied certificates without fetching issuers, OCSP responses, or CRLs.

With system roots, the default or an explicit **--system-ca**, macOS and Windows use native trust services that may access the network during verification, depending on local policy and cached certificates. A native verifier may return only its preferred path. If that path differs from the supplied chain, an explicit trust anchor can still verify the requested path.

## Reference

```sh
swys cert verify --help
```
