# Inspect key metadata

Read one supported private or public key and report its algorithm, size, and public fingerprints. Private key bytes are never included in the report.

Inputs accept one unencrypted PKCS#8, PKCS#1, or SEC1 private key or a PKIX public key in PEM or DER, or one unencrypted OpenSSH private key or authorized_keys public entry.

Raw DER and the decoded body of a PEM block must end with the key. Whitespace
around the PEM block is allowed.

SwYS reads and formats the complete key metadata before opening the output destination. Invalid key input leaves an existing output file unchanged.

Human reports default to **text**, with restrained styling on supported terminals. **--format plain** keeps the same layout without generated ANSI controls. **--style auto|rich|plain** overrides human text styling; the plain format takes precedence. Values remain intact and use terminal wrapping. File and encoded output default to plain presentation.


## Inspect a key file

```sh
swys cert key-inspect --input private.pem
swys cert key-inspect --input public.pem --format json
```

Use **--encoding base64** (or **-e base64**) to encode the entire metadata report, including its final newline. The default **raw** encoding leaves the selected format unchanged.

```sh
swys cert key-inspect --input public.pem --format json --encoding base64 --output key-report.b64
```

The **--format** flag accepts **text** (the default) or **json**. An unsupported format is rejected before opening or truncating the output file.

Inspection accepts the supported PEM, DER, and OpenSSH public containers. It does not decrypt password-protected private keys.

Use the public operation to emit a shareable public key rather than copying information from the inspection report.

```sh
swys help cert key-public
swys cert key-inspect --help
```
