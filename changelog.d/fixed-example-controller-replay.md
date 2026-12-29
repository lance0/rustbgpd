### Fixed

- The example Python controller waits for all route changes to succeed
  before signaling replay completion. A refused watch credential stops the
  controller. Reopening the watch triggers a fresh read, and the timer keeps
  reconciliation running while the watch is unavailable.
