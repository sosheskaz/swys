# Find the configuration file

Print the path SwYS would use, even if the file is missing or invalid.

```sh
swys config path
swys --config ./custom.toml config path
```

An explicit **--config** path takes priority over **SWYS_CONFIG**. Otherwise
SwYS uses swys/config.toml under an absolute XDG_CONFIG_HOME or ~/.config on
Unix, including macOS. On Windows it uses swys/config.toml under the roaming application data
directory. SwYS does not search the current directory for project settings.

## Next steps

```sh
swys config validate
swys config path --help
```
