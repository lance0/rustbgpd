### Changed

- Linux `[[fib_tables]]` can update changed prefixes without rereading the
  full table, and records only those prefixes on disk. Keep
  `fib-owned.json.delta` with `fib-owned.json` in the runtime state
  directory. See [FIB recovery](../docs/reference/configuration.md#fib_tables).
