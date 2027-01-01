### Fixed

- `rbgp config status` directs operators to recovery instead of retry or
  confirm when a failed rollback fences mutations. A history rollback now
  reports a pending confirmation before reading the requested entry or
  its external sources.
