# Discover configurable defaults

List the recognized keys, descriptions, environment names, resolved values
and sources. The list includes settings you have never written to the file.

```sh
swys config list
swys config list --format json
```

Use **--format plain** for unstyled output. JSON returns an array of entries.
A built-in default may depend on the operation, such as the certificate
lifetime for a leaf or a CA. Inspect one key to see how it is resolved.

## Next steps

```sh
swys config get cert.create.days --explain
swys config list --help
```
