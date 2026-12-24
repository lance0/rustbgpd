### Fixed

- Linux EVPN tries a write that the kernel refused again at each periodic kernel
  check (every 60 seconds), so a remote MAC, flood entry, route or neighbor
  comes back once the cause is gone. This includes multihomed MACs after another
  program deletes their nexthop group or its members (for example `ip nexthop
  flush`). Before, a write refused as permanent stayed out until its route
  changed or the daemon restarted, while an L3 nexthop-group write refused with
  `EINVAL` was tried again every few seconds per router MAC. Each try read the
  whole kernel state, so many of them kept the daemon busy. Only the first
  refusal of a write is logged as a warning, and
  `evpn_current_apply_failures{kind="l3"}` counts refused L3 writes by L3VNI.
- A remote MAC that was withdrawn while its VLAN was off the VXLAN port is
  deleted from the kernel once the VLAN is back. Before, it stayed there until a
  restart.
