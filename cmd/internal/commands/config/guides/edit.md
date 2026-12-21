# Edit the defaults file

Run **swys config edit** to open a private TOML draft. SwYS checks **VISUAL**
first, then **EDITOR**, then uses vi on Unix or notepad.exe on Windows.
You can include quoted arguments. SwYS starts the editor directly without
a shell. Choose a command that waits for the document to close, such as
**code --wait**.

```sh
swys config edit
swys --config ./demo.toml config edit
```

## Save or repair a file

A missing file starts with an empty draft. You can also edit a broken file.
Save the draft and exit the editor. SwYS checks the complete draft without
applying environment overrides, then atomically replaces the file if it
changed. An unchanged draft leaves the file alone.

If the editor fails, validation fails or another program changes the original
file, SwYS keeps your changed draft and reports its path. Open that copy to
recover your changes. If the editor stopped partway through saving, check
the reported draft directory for backup or temporary files. Review the
current file before trying again.

## Coordinate writers

By default, SwYS holds the writer lock from the time it takes the snapshot
until the edit finishes. Other SwYS writers wait. Reads continue to see the
saved configuration while you edit.

If another writer is waiting, finish the active edit or stop the SwYS
process holding the lock. The operating system releases the lock when
the process exits. Leave the lock file in place so all writers continue
to use the same file. Its presence alone does not mean an edit is active.

Use **--lock=false** to edit without the lock. SwYS still checks for changes
before saving. To change the default, set **config.edit.lock** in TOML or
**SWYS_CONFIG_EDIT_LOCK** in the environment. An explicit flag takes priority.
If the file cannot be decoded, the file preference is ignored for this edit.
The **set** and **unset** commands always lock.

```sh
swys config edit --lock=false
swys config get config.edit.lock --explain
```

## Next steps

```sh
swys config list --overrides
swys config validate
swys config edit --help
```
