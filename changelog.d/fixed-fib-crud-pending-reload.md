### Fixed

- `SetFibTable` and `DeleteFibTable` now refuse with `FAILED_PRECONDITION`
  while the accepted config file has `[[fib_tables]]` changes that are not
  running in the FIB reconciler, naming the differing tables. Previously a
  later FIB-table change could overwrite a reload edit whose FIB step was
  rejected and persist a table set that omitted the edit; nothing is changed
  now. Send SIGHUP again to retry the FIB step, or restart rustbgpd if it still
  cannot apply the accepted tables.
