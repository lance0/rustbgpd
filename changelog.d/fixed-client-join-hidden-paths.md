### Fixed

- A route-server client using per-client best can now receive its first
  table while a peer repeatedly changes a few prefixes with many hidden
  paths. The RIB briefly gives the build priority over incoming updates.
  [The pause is bounded](../docs/reference/rib-lifecycle.md), but a larger
  backlog can still delay the join.
