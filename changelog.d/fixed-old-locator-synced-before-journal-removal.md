### Fixed

- A confirmed config apply now makes the removal of an earlier transaction's
  locator durable before it deletes that transaction's journal. If the daemon
  was killed while it removed the locator, and power failed during the next
  confirmed apply, the old locator could come back without its journal, and
  the daemon refused to start until the locator was deleted by hand. The
  config file was not affected.
