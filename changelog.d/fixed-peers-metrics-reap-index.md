### Fixed

- Deleting a peer no longer scans every peer's metrics: each per-peer series is
  recorded when it is created and removed from that record at reap time.
