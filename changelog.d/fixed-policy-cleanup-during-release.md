### Fixed

- After a planned restart, an export policy change for several neighbors could
  wait until the held unicast routes had all been
  [released](../docs/reference/rib-lifecycle.md#restart). If its preparation
  timed out after 5 seconds, the RIB did not free the discarded table until the
  release ended, and the change waited for that. The table is now freed
  while the release runs.
