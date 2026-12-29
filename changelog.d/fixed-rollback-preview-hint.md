### Fixed

- `rbgp config diff --history N` no longer suggests `rbgp config rollback N`
  while a confirmed change is pending, when the daemon refuses every rollback.
  It names the `confirm` and `abort` commands instead.
