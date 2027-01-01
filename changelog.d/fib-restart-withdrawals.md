### Changed

- With `[[fib_tables]]`, a restart on the same boot keeps matching kernel
  routes until the table accepts a best path for the prefix, the end of
  replay, or the restart deadline. `rbgp rib fib` shows routes that still
  wait as `installed/restart_hold`. Withdrawals after replay of a prefix take effect
  even if another neighbor has not sent End-of-RIB. Families served by
  dynamic neighbors wait for the deadline on prefixes without an answer.
  Current best routes take priority over waiting routes under `max_routes`.
  A route whose withdrawal is blocked does not wait again after a second
  crash. A prepared restart keeps routes on exit, even if you edit the tables
  before the next start; an ordinary stop allows up to 90 seconds for cleanup.
  See [Start after a crash](../docs/reference/configuration.md#fib_tables).
