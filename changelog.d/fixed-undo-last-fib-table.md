### Fixed

- A confirmed config transaction that deletes the last `[[fib_tables]]` entry
  can now be undone. Before, the abort and the timeout failed with
  `abort_failed` or `auto_revert_failed`, and the table and its kernel routes
  stayed gone until a restart. An ordinary config transaction and
  `rbgp config rollback` can now also add a table back after the last one was
  deleted, as SIGHUP and `rbgp fib-table set` already could. If the daemon
  started without a table, the first one still needs a restart. See
  [FIB tables](../docs/reference/reload-matrix.md#fib_tables-and-fib-runtime).
