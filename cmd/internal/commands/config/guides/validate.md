# Check SwYS defaults

Check the whole file and recognized environment overrides without running
network, cryptographic or other operational commands. Success is silent.
The second example requires an existing custom.toml in the current directory.

```sh
swys config validate
swys --config ./custom.toml config validate
```

Malformed TOML, unknown keys and wrong TOML types can prevent normal commands
from running. Other errors, such as an invalid timeout string, may surface only
when a command uses the setting. Validation checks them together. Conditions
that depend on command arguments still apply at execution.

Use **config path** to locate a damaged file. To run an operational command
with built-in defaults while repairing the file, pass **--no-config**.

## Next steps

```sh
swys config path
swys config validate --help
```
