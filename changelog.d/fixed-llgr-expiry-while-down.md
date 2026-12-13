### Fixed

- If a peer reconnects, refreshes some routes and disconnects again before
  synchronization, the original Long-Lived Stale Time now bounds retention
  while the peer is down. Previously, the refreshed routes could remain
  selected for another full retention period.
