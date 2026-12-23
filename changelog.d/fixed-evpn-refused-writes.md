### Fixed

- Linux EVPN tries a write that the kernel refused again at each periodic
  kernel check (every 60 seconds), so a remote MAC, flood entry, route or
  neighbor comes back once the cause is gone. Before, it stayed out until its
  route changed or the daemon restarted, for example after a VLAN was off the
  VXLAN port for a moment, while IPv6 was off on the L3VXLAN device, or while
  the remote VTEP address was also a local address in the VRF. Only the first
  refusal of a write is logged as a warning, and
  `evpn_current_apply_failures{kind="l3"}` counts refused L3 writes by L3VNI.
- A remote MAC that was withdrawn while its VLAN was off the VXLAN port is
  deleted from the kernel once the VLAN is back. Before, it stayed there until
  a restart.
