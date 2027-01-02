### Added

- `bmp_collector_connected{collector}` is 1 when connected, 0 otherwise. Each
  configured collector has a series from startup. The `collector` label
  follows address changes; removal drops the series. `rbgp bmp` and
  `BmpService.ListCollectors` (outside v1) show state and last failure reason.
  See the overview dashboard and `BmpCollectorDisconnected` alert.
