### Fixed

- With BMP enabled, the periodic per-peer statistics no longer walk every
  advertised route of peers outside update groups. Stat types 15 and 17
  (post-policy Adj-RIB-Out routes, in total and per AFI/SAFI) now come from
  maintained per-family counters, so a large ungrouped Adj-RIB-Out can no
  longer stall route processing once a minute. When that walk outran the
  RIB query deadline, the tick's statistics reports went out without stat
  types 15 and 17 and without the per-family RPKI validation counts.
