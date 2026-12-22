### Fixed

- After a planned restart, End-of-RIB for a family whose
  [`gr_eor_grace_time`](../docs/reference/configuration.md#planned-restart-end-of-rib-grace-window)
  window ended could be sent late: toward a neighbor that had missed an update
  while route selection for another family was still deferred, it was sent only
  once that other family was released, up to the end of the restart-marker
  window. It is now sent when the window ends.
