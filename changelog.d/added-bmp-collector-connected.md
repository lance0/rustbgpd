### Added

- `bmp_collector_connected{collector}` is 1 when connected, 0 otherwise.
  It follows configured addresses from startup to removal. Check
  `BmpCollectorDisconnected` or the last failure in `rbgp bmp` or
  `BmpService.ListCollectors` (outside v1).
