### Fixed

- When a configuration transaction is aborted or times out, a static neighbor
  that exceeded both the trial and restored prefix limits keeps its original
  restart deadline if the interval is unchanged. Previously, the rollback
  canceled the restart, and the neighbor stayed stopped until it was enabled.
