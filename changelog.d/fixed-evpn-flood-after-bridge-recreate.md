### Fixed

- EVPN now remembers when a flood or remote-MAC operation failed because its
  bridge-attached VXLAN target was missing, and forgets that VNI's remembered
  failures once a probe resolves the target again, regardless of instance
  readiness. Removing and restoring the instance before the target resolves
  keeps the failure remembered until the restored probe resolves it. After a
  bridge is deleted and recreated, an operation refused while the target was
  missing—such as withdrawing a remote Type 3 route—is attempted again and
  removes its zero-MAC flood entry instead of leaving broadcast and
  unknown-unicast traffic pointed at the old VTEP until restart.
