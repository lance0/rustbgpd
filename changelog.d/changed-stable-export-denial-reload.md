### Changed

- A group of single-best unicast peers can share a clean export-policy reload
  when its export denials do not change. A group in a normal table can keep
  at most 56 stable denials this way. Denial tables don't shrink, so a group
  that once held more denials can stay above the limit after some are
  removed. Larger sets take the authoritative path. Each denial must keep its
  prefix, source, path ID and policy label, and each peer's filtered-route
  history must match. Split horizon, denial events and per-policy counters
  are unchanged. Every other reload with export denials still takes the
  authoritative path.
