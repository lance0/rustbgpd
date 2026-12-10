### Fixed

- A closed drain (the peer closes or TCP fails with input left unread)
  miscounted a drained UPDATE that arrived behind a held Enhanced Route
  Refresh boundary pair: the boundaries' local bookkeeping — the `BoRR`'s
  window snapshot and the `EoRR`'s sweep — had not applied, so the UPDATE
  counted against the unswept identities and, near the max-prefix limit,
  tripped a Cease that turned a GR-retentive TCP failure into a latched
  max-prefix teardown. The end could also land on the old window instead
  of the one the held `BoRR` opened. The drain now applies held
  boundaries' local effects in stream order — a `BoRR` before the `EoRR`
  that ends the window it opened — and applies a refresh timeout that
  comes due inside the drain the same way, before counting anything
  decoded behind it; the RIB still receives every boundary message
  unchanged, in stream order. This closes the drain-side gap the live-path fix
  left (only `Admit::All` bypasses the past-hold guard).
  **Operator-visible:** a peer near its limit under a held RIB channel or
  fleet hold, with an enhanced refresh in flight, no longer risks a
  spurious max-prefix Cease when its TCP connection drops: the stale
  markers are swept first and the last UPDATE counts after them.
