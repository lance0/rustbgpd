### Fixed

- Per-session route-accounting hash tables now release their backing storage
  on `SessionDown` instead of retaining lifetime peak bucket capacity while a
  session is down or idle, matching the disconnect cleanup already used for
  the import explain cache, rejected-route store, and validation retention.
