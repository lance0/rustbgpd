### Fixed

- `SetFibTable` and `DeleteFibTable` now refuse with `FAILED_PRECONDITION`
  while the accepted config file has `[[fib_tables]]` changes that are not
  running in the FIB reconciler, naming the differing tables. Before, a
  FIB-table change could overwrite a reload edit whose FIB step was rejected.
