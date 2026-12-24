### Fixed

- An abort or a timeout now undoes a confirmed config transaction when `[policy]
  rpol_files` is set. Before, every such undo failed with `abort_failed` or
  `auto_revert_failed`, and the unconfirmed config kept running until a restart.
  This affected v0.69.0 and later for most transactions, and earlier releases
  for one that changes only `[[fib_tables]]`. The undo restores the policies
  that ran before from memory, even if their files were edited or deleted in the
  meantime. A restart before the undo still needs the earlier files: without
  them the daemon refuses to start. See
  [commit-confirm](../docs/reference/operations.md#config-diff-dry-run-reload).
