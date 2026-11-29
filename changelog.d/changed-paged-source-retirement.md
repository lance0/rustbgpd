### Changed

- A clean export-policy reload no longer releases the old update group's
  table inside its transition fence. The old table leaves service at the
  commit as before, and its memory is released in bounded turns afterwards,
  so unrelated route updates wait less during a large route-server reload. A
  table that cannot be released in turns is released at the commit as before
  and counted by `bgp_rib_paced_fallback_total{job="source_retirement"}`; see
  [Paced-job fallbacks](../docs/reference/operations.md#paced-job-fallbacks).
