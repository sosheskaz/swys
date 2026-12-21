# Edit the defaults file

Run **swys config edit** to open a private TOML draft. SwYS checks **VISUAL**
first, then **EDITOR**, then uses vi on Unix or notepad.exe on Windows.
SwYS starts the editor directly without a shell. On Windows, use double
quotes around paths or arguments containing spaces in **VISUAL** or
**EDITOR**. Single quotes are literal. Choose a command that waits for the
document to close, such as **code --wait**. On Unix, the editor handles
Ctrl-C while it is open.

```sh
swys config edit
swys --config ./demo.toml config edit
```

## Save or repair a file

On Unix, if SwYS rejects a group- or world-writable temporary directory
without the sticky bit (including mode 0775), set **TMPDIR** to a directory
you own with mode 0700.

A missing file starts with an empty draft. You can also edit a broken file.
Save the draft and exit the editor. SwYS checks the complete draft without
applying environment overrides, then atomically replaces the file if it
changed. An unchanged draft leaves the file alone.

If validation fails in a terminal, SwYS shows the error and asks
**Reopen this draft? [Y/n]**. Press Enter to fix the same draft. Type
**n** to stop and keep your changes for later. SwYS skips the prompt if
standard input or standard error is redirected.

## Recover an edit

If you stop, the editor fails or another writer saves first, SwYS keeps
your changed draft. Run the printed command to review a fresh private
copy. The backup stays in place.

```sh
swys config edit --resume ./saved-draft.toml
```

Review the current file first. Saving replaces the whole file, including
changes made since the earlier session. If you leave a valid recovery
draft unchanged, SwYS asks before applying it. Press Enter to leave the
current file alone. Without a terminal, an unchanged recovery draft cannot
replace a different file.

If the editor stopped partway through saving, check the reported draft
directory for backup or temporary files.

## Coordinate writers

By default, SwYS holds the writer lock from the time it takes the snapshot
until the edit finishes. On a first edit this can create the configuration
directory and a reusable lock file even if you make no changes. Reads
continue to see the saved configuration while you edit.

Other writers print one message to stderr while waiting. Press Ctrl-C to
cancel a waiting command. Finish the active edit before running **config set**
or **config unset** from the same terminal, including from an editor shell.
The operating system releases the lock when the process exits. Leave
the lock file in place so all writers continue
to use the same file. Its presence alone does not mean an edit is active.

Use **--lock=false** to let other writers proceed while the editor is open.
SwYS still locks a changed draft for the final check and save. If another
writer changed the original, your draft is kept for recovery. To change
the default, set **config.edit.lock** in TOML or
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
