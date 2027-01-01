### Changed

- With `[[fib_tables]]`, a restart on the same boot keeps matching kernel
  routes until the first best path for each prefix, the end of replay, or
  the restart deadline. Withdrawals after replay of a prefix take effect
  even if another neighbor has not sent End-of-RIB. Families served by
  dynamic neighbors wait for the deadline on prefixes without an answer.
  Current best routes take priority over waiting routes under `max_routes`.
  A second crash cannot reopen a blocked withdrawal. A prepared restart keeps
  routes on exit; an ordinary stop allows up to 90 seconds for cleanup.
  See [Start after a crash](../docs/reference/configuration.md#fib_tables).
