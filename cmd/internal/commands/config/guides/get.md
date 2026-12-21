# Read a default

Print one resolved value on stdout. Use the canonical dotted key from
**config list**, even when you normally invoke the command through an alias.

```sh
swys config get http.timeout
swys config get http.timeout --explain
swys config get http.timeout --format json
```

Use **--explain** to see the description, environment name, winning source
and contributing values in priority order. JSON returns the full entry with
source information. An explicit flag on an operational command still overrides
the value you see here. The report shows defaults before a specific invocation
is known. For example, **global.format** applies to HTTP response reports,
while a body-only request keeps its own format.

## Next steps

```sh
swys help config set
swys config get --help
```
