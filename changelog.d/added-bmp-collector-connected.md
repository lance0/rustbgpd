### Added

- `bmp_collector_connected{collector}` reports `1` while a BMP collector
  connection is established and `0` otherwise. The series exists from startup
  for every configured collector, is removed when a live change removes the
  collector, and moves with the `collector` label when its address changes.
  `rbgp bmp` lists configured collectors with the same state and the reason of
  the last failure, and `BmpService.ListCollectors` exposes the same rows
  outside v1. The shipped alert pack adds `BmpCollectorDisconnected`, and
  the overview dashboard shows each collector's state.
