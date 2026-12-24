### Fixed

- After a planned restart, an export policy change for several neighbors could
  wait until the held unicast routes had all been
  [released](../docs/reference/rib-lifecycle.md#restart). If preparing the
  change timed out after 5 seconds, rustbgpd did not free the discarded table
  until all held routes had been sent, and the change waited for that. The
  table is now freed while the held routes are still being sent.
