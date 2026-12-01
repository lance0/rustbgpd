### Changed

- A group of single-best unicast peers can share a clean export-policy reload
  when its export denials do not change. The limit is 56 denials, or 64 when a
  paged build published the old or new group's table. Each denial must keep
  its prefix, source, path ID and policy label, and each peer's
  filtered-route history must match. Split horizon, denial events and
  per-policy counters are unchanged. Every other reload with export denials
  still takes authoritative apply.
