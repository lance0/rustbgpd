### Fixed

- Bound clean export-policy reload inventory walks to one physical slab
  page per fenced actor poll when a prepared inventory is missing or
  unusable, replacing the single-turn destination key snapshot and
  hoisting cohort RS ASN collection out of per-page polls.
