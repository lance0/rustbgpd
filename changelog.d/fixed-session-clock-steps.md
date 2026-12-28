### Fixed

- `rbgp doctor` reports an unknown session duration instead of a stuck
  peer when event times run backward or predate daemon startup. It still
  honors administrative state. `MrtDumpStale` now tells operators to check
  clock sync before concluding that dumps stopped.
