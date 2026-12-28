### Fixed

- `rbgp reload` and `rbgp config last-reload` now say why the config file did
  not load, with line and column when known.
- For a config file that does not load, the log and `rustbgpd --check` could
  print a line with a secret, such as a mistyped `token = "..."`. They now hide
  every source line that could hold one, and show its position and the reason.
- If a file has both `fib_tables = []` and `[[fib_tables]]`, or the same for
  another list, the load error names the line to delete. If a container has no
  config file, the error shows how to print a starting one.
- A committable text `rbgp config plan FILE` says to run `rbgp reload` when
  `FILE` is the local daemon's own config file, because `rbgp config apply`
  refuses to overwrite it as changed on disk. JSON output does not include this
  note.
- If the daemon cannot write its config file, the error now names the directory
  that its user must be able to write. The old advice, to change the owner of
  the file, did not help. The tarball and source install steps now create
  `/etc/rustbgpd` for the daemon user. For an existing install, run
  `sudo chown rustbgpd:rustbgpd /etc/rustbgpd`.
- On the daemon host, the first `rbgp` command that makes the daemon rewrite
  your config file warns that your comments and layout are gone and the file
  mode is `0600`. Keep an annotated copy elsewhere.
- If a command is refused because the config file has an edit that you did not
  load, the error names the directory with the last accepted config. See how to
  [undo an edit](../docs/reference/configuration.md#undo-an-edit-of-the-config-file).
- Streamed plan and apply errors now give the chunk and config size limits in
  bytes. History and confirmed-apply errors no longer describe the limits of
  4,096 `.rpol` files and 65,536 datasets as bytes. The limits have not changed.
