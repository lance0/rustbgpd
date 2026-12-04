### Fixed

- A clean export-policy reload no longer yields after each member stride when
  the interval for servicing reads and timers expires. The RIB checks its
  25 ms poll budget between members; readiness remains available.
