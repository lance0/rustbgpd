### Fixed

- Batched export-policy changes and restores apply each limited client's
  outbound admission rules during regroup. Eligible unlimited movers keep
  sharing their update. See the [reload matrix](../docs/reference/reload-matrix.md)
  for the daemon-wide delay possible during a cold build or final cleanup.
