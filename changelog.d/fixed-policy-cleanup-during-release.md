### Fixed

- After a planned restart, an export policy change for several neighbors could
  wait until the routes held for the restart had all been
  [released](../docs/reference/rib-lifecycle.md#restart). If preparing the
  change timed out after 5 seconds, rustbgpd did not free the unused table
  until then, and the change waited for that. The table is now freed while
  routes held for the restart are still being sent.
