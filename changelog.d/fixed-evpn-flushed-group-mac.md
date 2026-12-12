### Fixed
- **EVPN Linux dataplane:** EVPN again forwards to a multihomed remote MAC after
  its VXLAN row was lost, for example after `bridge fdb flush`. Such a MAC
  points to a nexthop group. The daemon gave it up, took the remaining bridge
  row for another program's, and never installed the MAC again. It now adds the
  missing VXLAN row with the same nexthop group and leaves the bridge row as it
  is, like it already does for MACs behind a single VTEP.
