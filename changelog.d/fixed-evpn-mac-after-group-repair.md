### Fixed

- Linux EVPN now retries missing multihomed MAC entries after it restores
  a deleted nexthop group. Previously the group could return while traffic
  to those MACs still had no VXLAN forwarding entry.
