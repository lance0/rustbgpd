### Fixed

- After a bridge or VLAN change, EVPN no longer advertises hosts from the old network,
  even if queued events or a kernel comparison still refer to it.
