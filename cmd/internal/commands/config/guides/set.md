# Write a default

Supply the canonical key and a value in flag syntax. SwYS creates the file if
needed and writes the appropriate TOML type. For example, durations are quoted
strings and booleans are unquoted. Run this example in a fresh directory to
keep the changes in a separate file.

```sh
swys --config ./demo.toml config set http.timeout 2m
swys --config ./demo.toml config set http.follow false
swys --config ./demo.toml config get http.timeout --explain
```

A new setting gets a descriptive comment. Adding a key to an inline table can
expand it to multiple lines using TOML 1.1. Updating an existing value preserves
its comments. An existing symlink continues to point at the updated file.

All writers lock before saving. **config edit** also holds the lock while
the editor is open by default. Reads never acquire the lock.
SwYS leaves an empty file beside the resolved configuration
so writers keep using the same lock across edits. Its name starts with
**.swys-config-** on Unix and is **.swys-config.lock** on Windows. On shared
filesystems, coordination across machines requires remote locking support.
SwYS checks for external changes before replacing the file.
On Unix, edits fail if SwYS cannot preserve ownership,
permissions or access controls, or if the file has multiple hard links.
Fix the reported conflict before retrying.

The command prints one message to stderr if it has to wait for a writer.
Press Ctrl-C to cancel the wait. Only the requested file setting changes.
Environment overrides still take priority and are never copied into the file.

## Next steps

```sh
swys --config ./demo.toml config validate
swys help config unset
swys config set --help
```
