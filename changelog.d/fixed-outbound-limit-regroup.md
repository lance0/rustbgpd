### Fixed

- A peer with an outbound prefix limit that falls behind and leaves its
  update group now keeps its prefix usage during recovery. Slow-peer
  isolation, a policy change or a newly sendable family could otherwise
  leave stale routes on the peer beyond its IPv4 or IPv6 limit. This
  covers a limit that was installed before the peer fell behind. A first
  limit installed while the peer is still recovering can let it end above
  the limit if the daemon has no complete record of what it sent, for
  example after that record was refused for memory.
