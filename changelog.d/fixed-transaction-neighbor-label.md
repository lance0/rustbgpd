### Fixed

- `rbgp config apply` no longer resets a BGP session when it changes only a
  static neighbor's `description`, `admin_down_reason`, `log_level` or
  `gr_eor_grace_time`. The edit is applied in place, as SIGHUP does, and so is
  its undo when a confirmed transaction is aborted or times out. A
  `description` edit of an interface-only neighbor also keeps the session, on
  SIGHUP and in a transaction.
  **Operator-visible:** the text of `rbgp config plan` ends with the number of
  sessions that will reset. See
  [the reload matrix](../docs/reference/reload-matrix.md#neighbor-fields-that-keep-the-session).
