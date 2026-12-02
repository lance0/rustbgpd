### Fixed

- Batched export-policy changes and restores apply each limited client's
  outbound admission rules during regroup. Each paced command moves at most
  one limited client. Eligible unlimited movers keep sharing their update.
  See the [reload matrix](../docs/reference/reload-matrix.md) for the daemon-wide
  delays possible during a full-table resync, cold build or final cleanup.
