## Fixed

- After a planned restart, an export policy change no longer waits for
  the entire unicast [selection release](../docs/reference/rib-lifecycle.md#restart)
  to finish before the RIB can free a table from a timed-out preparation.
