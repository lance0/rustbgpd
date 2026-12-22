### Fixed

- Linux EVPN now recovers multihomed MAC entries after another program
  deletes their nexthop group or its members, for example with
  `ip nexthop flush`. The kernel refuses writes that name a missing nexthop,
  and the daemon treated that as final: MACs stayed without a VXLAN
  forwarding entry, or kept a VTEP that had left the segment, even after the
  nexthops were back. Refused nexthop-group and MAC writes now run once more
  after each periodic kernel check (every 60 seconds).
