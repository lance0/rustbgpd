### Fixed

- A change by command that cannot write the config file names the directory
  the daemon needs and its user. It gives the exact command where that is safe:
  `chmod` for the daemon's own directory, `chown` only for a directory named
  after the daemon, never for a shared one such as `/usr/local/etc`. The message
  used to ask for a `chown` of the file, which does not help. The tarball and
  source install steps now create `/etc/rustbgpd` for the daemon's user.
- `rbgp doctor` adds `config_dir.writable`. It is yellow when the daemon
  cannot write the directory of its config file, or when
  `rbgp config apply --confirm-id` would refuse that directory because another
  user owns it or can write it. A directory mounted read-only is green, with a
  note.
- `rbgp reload` and `rbgp config last-reload` print why the config file did
  not load, with file, line, column, and message, instead of only
  `step_rejected at parse.preflight`. The `GetLastSighupReload` RPC adds
  `failure_detail` for it. This text never quotes the file and
  shows a quoted value as `"..."`.
- For a config file that does not load, the log and `rustbgpd --check` show
  the source line only if the file is valid TOML and the line is one
  `key = value` setting that the config has and that holds no secret. For any
  other line, such as `token = "..."` or a setting with a comment, they print
  the position and the reason.
- `rbgp config plan` of the daemon's own config file says that
  `config apply` would refuse it and names `rbgp reload`.
- `rbgp config diff --history N` shows the same readable diff as
  `rbgp config diff FILE`, and not only section names.
- The text of `rbgp config plan`, `apply`, and `rollback` is shorter: each
  section and token appears once, and only neighbors whose outgoing routes are
  computed again are listed. `--json` still has every detail.
- `rbgp neighbor X add` for an existing neighbor, and attempts such as
  `rbgp neighbor X set`, name the way to change a neighbor: edit the file and
  run `rbgp reload`. An apply without its token names `rbgp config plan`.
- The `rbgp` command that makes the daemon rewrite an edited config file for
  the first time says that comments are gone and the mode is `0600`.
- The refusal after an unloaded edit of the config file says where the last
  accepted config is, and the configuration reference shows how to
  [undo the edit](../docs/reference/configuration.md#undo-an-edit-of-the-config-file)
  with its secrets.
- The load error for a table such as `[[fib_tables]]` next to a written
  `fib_tables = []` names the line to delete.
