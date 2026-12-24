### Fixed

- **Dynamic neighbor max-prefix restart timer after replacing a disabled static
  neighbor**: accepting a dynamic neighbor at an address previously held by a
  disabled static neighbor inside a confirmed config transaction now clears the
  deleted neighbor's trial-disabled state, so a max-prefix stop on the live
  dynamic member retains its automatic restart timer if a later config
  transaction temporarily removes `max_prefix_restart_seconds` and rolls back.
