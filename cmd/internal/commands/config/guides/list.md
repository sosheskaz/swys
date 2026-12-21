# Discover configurable defaults

List the recognized keys, descriptions, environment names, resolved values
and sources. The list includes settings you have never written to the file.

```sh
swys config list
swys config list --overrides
swys config list --format json
```

Use **--overrides** to show only keys set directly in the file or environment,
even when they match the built-in default. A shared setting appears once.
Keys that only inherit it are omitted. If a shared environment variable
overrides a command-specific file value, the command's row still shows the
effective value and source.

Use **--format plain** for unstyled output. JSON returns an array of entries,
or an empty array when no settings match.
A built-in default may depend on the operation, such as the certificate
lifetime for a leaf or a CA. Inspect one key to see how it is resolved.

## Next steps

```sh
swys config get cert.create.days --explain
swys config list --help
```
