### Changed

- A group of single-best unicast peers can share a clean export-policy reload
  when its export denials do not change. A group in a normal table can keep
  at most 56 stable denials this way. Larger sets take the authoritative
  path. Denial tables don't shrink, but the check reads the smaller of the
  current and destination tables, so a reload hands off for size only when
  both groups' denial tables once held more than 56. Each denial must keep its
  prefix, source, path ID and policy label, and each peer's filtered-route
  history must match. Split horizon, denial events and per-policy counters
  are unchanged. Every other reload with export denials still takes the
  authoritative path.
