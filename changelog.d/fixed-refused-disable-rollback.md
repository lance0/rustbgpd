### Fixed

- A disable that finds no neighbor no longer prevents a later dynamic
  neighbor at that address from restarting when a configuration rollback
  lifts its prefix limit. A disable that took effect still stands even
  if the session was slow to stop.
