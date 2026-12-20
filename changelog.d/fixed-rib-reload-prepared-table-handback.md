### Fixed

- Export-policy reloads that moved one update group but could not use the fast
  path previously discarded their prepared destination table and built it a
  second time, and next-hop-only policy changes built it three times. When a
  classified single-group batch falls back before commit, the RIB now hands the
  finished prepared table to the authoritative fallback path and settles it once
  instead of rebuilding it; mixed-profile or pre-classification authoritative
  fallbacks still discard the prepared table in pages first (all-deferred
  limited batches keep settling after their paced walk), and a new client
  arriving in between can still claim or displace the prepared table, so a
  second build remains possible.
