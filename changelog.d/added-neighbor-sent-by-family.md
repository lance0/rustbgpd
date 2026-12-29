### Added

- Neighbor detail shows the routes sent in each family. `Prefixes Sent` counts
  unicast only, so a neighbor with VPN, labeled, EVPN or FlowSpec routes seemed
  to get fewer routes than it did. `NeighborState` and `rbgp --json neighbor
  PEER` have them as `prefixes_sent_by_family`, and `rbgp-json` is now 2.1 for
  neighbor and FlowSpec commands. The meaning of `prefixes_sent` is unchanged.
