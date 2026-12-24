### Fixed

- When a path that a BGP Role blocks toward a client with Add-Path send leaves
  and later returns, the RIB reports the block again. Before, it could keep a
  stale record of the block if the client's other paths stayed the same, and
  report nothing.
