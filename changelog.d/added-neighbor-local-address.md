### Added

- Per-neighbor and peer-group `local_address` setting for choosing a neighbor's
  outgoing source IP and enforcing its inbound destination IP without changing
  the daemon's global listener (`[global].listen_addresses`). Supports IPv4 and
  IPv6 unicast peers (including dynamic neighbors via their peer group),
  restarts static sessions on reload or API change (accepted dynamic members
  pick up the change at their next connection), and is exposed through the
  gRPC `NeighborConfig` / `PeerGroupDefinition` messages, `rbgp`, config diff,
  and `rbgp config effective`. See
  [Configuration reference](../docs/reference/configuration.md).
