### Fixed

- `rustbgpd --diff` and `rbgp config diff` now show ordered TCP-AO rotations
  as SIGHUP changes rather than requiring a daemon restart. Check the live
  key IDs and rotation phase after each step.
