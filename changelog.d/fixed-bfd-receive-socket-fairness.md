### Fixed

- BFD now services every receive socket fairly. A sustained UDP flood to one
  BFD receive socket (single-hop IPv4 or IPv6, or multihop) could starve the
  others, so their healthy BFD sessions hit Detect timeouts and took their BGP
  sessions down with them. Shutdown, reload, configuration changes and timers
  still take priority over received packets.
