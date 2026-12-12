### Fixed

- A peer that falls behind and leaves an update group now keeps its
  outbound prefix usage during recovery. Slow-peer isolation, a policy
  change or a newly sendable family could otherwise leave stale routes
  on the peer beyond its IPv4 or IPv6 limit.
