### Fixed

- Link-drain changes for an Ethernet Segment are now applied only to the
  interface binding they were planned for. Rebinding a segment to another
  interface no longer lets a carrier loss on the old link drain the healthy
  replacement, or a stale recovery clear the reason seeded for a failed
  replacement circuit. If the original interface returns before the next
  check, the daemon checks its carrier again and applies any missed drain
  or completed recovery.
