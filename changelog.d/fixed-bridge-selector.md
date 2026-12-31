### Fixed

- After a bridge or VLAN change, EVPN no longer advertises hosts from the old network,
  even if queued events or a kernel comparison still refer to it.
  If the first read runs before the new bridge inventory arrives, EVPN retries one
  second after the update instead of waiting ten seconds.
