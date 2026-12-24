### Fixed

- A confirmed config transaction that changes only `[[fib_tables]]` is now
  refused if a policy or dataset file is missing, is invalid, or differs from the
  accepted one. Before, it could commit after a dataset was edited, or after a
  symlink to these files was moved, without a reload. If the daemon then stopped
  before the confirmation, it refused to start. Reload with SIGHUP first, then
  apply. After such an edit, a direct `ApplyConfigTransaction` call with a
  `confirm_id`, or a commit-confirmed gNMI Set, now gets `FAILED_PRECONDITION`
  even without a config change, not a no-op answer. Unconfirmed transactions are
  unchanged. See
  [config transactions](../docs/reference/operations.md#config-diff-dry-run-reload).
- If the daemon refuses to start during commit-confirm recovery because a policy
  or dataset file changed, the error now names the first file that differs, or
  says that the list of files differs.
