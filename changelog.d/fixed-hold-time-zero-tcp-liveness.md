### Fixed

- Sessions that negotiate a zero BGP hold time now use TCP keepalive to detect
  a lost idle connection. The probes are visible on the wire; there is no
  change to `min_hold_time` or to sessions that negotiate a non-zero hold time.
  An ordinary close also bounds a stalled write by its 250 ms flush budget,
  even with `send_hold_time = 0`. A NOTIFICATION that cannot be written within
  the budget may not reach the peer.
