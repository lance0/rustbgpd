### Fixed

- With BMP enabled, the periodic per-peer statistics no longer walk every
  advertised route of peers outside update groups. Stat type 17 (Adj-RIB-Out
  routes per AFI/SAFI) now comes from maintained per-family counters, so a
  large ungrouped Adj-RIB-Out can no longer stall route processing once a
  minute or push the statistics past their reply deadline, which dropped
  that tick's statistics report.
