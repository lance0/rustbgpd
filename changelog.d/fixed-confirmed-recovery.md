### Fixed

- `rbgp config status` no longer adds retry or confirm commands to the
  daemon's recovery instructions after a fenced rollback. A history rollback now
  reports a pending confirmation before reading the requested entry or
  its external sources.
