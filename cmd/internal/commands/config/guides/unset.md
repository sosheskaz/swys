# Remove a file default

Remove one stored value. This exposes the next applicable source, such as a
shared setting or the built-in default. Start with the example file from
**swys help config set**.

```sh
swys --config ./demo.toml config unset http.timeout
swys --config ./demo.toml config get http.timeout --explain
```

The command prints one message to stderr if it has to wait for a writer.
Press Ctrl-C to cancel the wait. SwYS removes the description immediately above
the key only if it still matches the current generated comment. Edited comments
remain. Environment overrides are unaffected.

## Next steps

```sh
swys --config ./demo.toml config list
swys config unset --help
```
