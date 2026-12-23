### Fixed

- After a planned restart, peer-group lookups and other independent reads
  can finish while the RIB sends a batch of routes to many neighbors.
