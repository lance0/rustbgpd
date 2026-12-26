### Fixed

- `rbgp config apply` accepts your own configuration file again and again. The
  first apply writes `config_epoch` and `[global] ebgp_requires_policy` into the
  daemon's file, and every later apply of a file that leaves them out, such as
  the starter files, was refused with `Restart-required sections: config_epoch`.
  An aborted or expired change had the same effect. Now only the
  [effective values](../docs/reference/configuration.md#config_epoch) count, in
  transactions, reloads and diffs. A file that really changes one of them is
  refused as before, and the refusal says what to do.
  **Operator-visible:** a reload of a file that leaves these values out no longer
  logs an `ERROR` or lists `config_epoch` as pending a restart.
- `[policy.explain]` and `[policy.reject_retention]` no longer count as changes
  that need a daemon restart. `rbgp config apply` commits them, alone or with
  other edits except `[[fib_tables]]`, and the plan, the apply and the diff say
  that they apply at each neighbor's next session.
  **Operator-visible:** in the unversioned `--diff --json` document,
  `policy_explain_changed` and `policy_reject_retention_changed` moved from
  `restart_required` to `reload_applied`.
  `rbgp config last-reload` no longer lists the two sections in
  `pending_restart_required_fields`. A reload that changes them records
  `policy.explain.sync` with the section name as an applied operation, also
  when it changes neighbors or policies too.
