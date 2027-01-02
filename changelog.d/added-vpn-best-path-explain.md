### Added

- `rbgp rib --prefix P --rd RD --explain` and `ExplainBestPath` with `rd`
  explain one VPNv4/VPNv6 (RD, prefix) best path with the same decisive step
  names, order, and compared values as unicast, including
  `next_hop_unreachable` and the LLGR stale reasons. VPN selection has no
  configured-network, RPKI, or ASPA step. The response and CLI JSON carry
  `route_distinguisher`; a destination RT-Constrain filter remains the
  existing export explain's `rt_membership` rung.
  During restart selection deferral, the explanation shows only the frozen
  VPN best path, or `NOT_FOUND` if none was selected.
