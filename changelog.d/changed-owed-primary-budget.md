### Changed

- While catching up receivers that ran out of send credit, the RIB now
  processes queued updates for up to one flush budget instead of yielding
  after every update. It still checks timers and serves reads between units.
