### Fixed

- `rbgp reload` and `rbgp config last-reload` now say why the config file did
  not load, with line and column when known.
- The log and `rustbgpd --check` now hide source lines for invalid TOML,
  unknown keys, secret settings and inline tables. They still show the
  position and reason. A rejected value for a known nonsecret setting,
  such as `listen_port`, can still appear in both places.
- If a file has both `fib_tables = []` and `[[fib_tables]]`, or the same for
  another list, the load error names the line to delete. If a container has no
  config file, the error shows how to print a starting one.
- A committable text `rbgp config plan FILE` says to run `rbgp reload` when
  `FILE` is the daemon's own config file, because `rbgp config apply` refuses
  to overwrite it as changed on disk. This note requires a local Unix socket
  and does not appear in JSON.
- If the daemon cannot write its config file, the error now names the directory
  that its user must be able to write. The old advice, to change the owner of
  the file, did not help. The tarball and source install steps now create
  `/etc/rustbgpd` for the daemon user. For an existing install, run
  `sudo chown rustbgpd:rustbgpd /etc/rustbgpd`.
- The first rewrite drops comments and layout and sets the file mode to
  `0600`. Keep an annotated copy elsewhere. The `rbgp` command that causes
  that rewrite warns on stderr only if it can read the file, connects over a
  local Unix socket and runs without `--json`. Later commands do not warn.
- If a command is refused because the config file has an edit that you did not
  load, the error names the directory with the last accepted config. See how to
  [undo an edit](../docs/reference/configuration.md#undo-an-edit-of-the-config-file).
- Streamed plan and apply errors now give the chunk and config size limits in
  bytes. History and confirmed-apply errors no longer describe the limits of
  4,096 `.rpol` files and 65,536 datasets as bytes. The limits have not changed.
