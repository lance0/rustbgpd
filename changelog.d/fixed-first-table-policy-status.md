### Fixed

- `rbgp config last-reload` no longer reports `converged` too early (affected:
  v0.90.0 to v0.90.4). It could do so when an export policy or a dataset
  changed while a client outside the update groups (Add-Path, `orr_vantage`, a
  policy that reads the client, or conditional advertisements) was still
  getting a first table of 10,000 routes or more. The client could still hold
  routes that the new policy denies; they were withdrawn later, with the rest
  of the table. It now counts as pending until then, in `rbgp neighbor` too.
  The same applies to a dataset update while such a client is behind on
  reading.
