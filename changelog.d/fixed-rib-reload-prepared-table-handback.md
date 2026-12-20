### Fixed

- Export-policy reloads that could not use the fast path previously discarded
  their prepared destination table and built it a second time, and
  next-hop-only policy changes built it three times. The RIB now hands the
  finished prepared table to the fallback path and settles it once instead of
  rebuilding it; a new client arriving in between can still claim or displace
  the prepared table, so a second build remains possible.
