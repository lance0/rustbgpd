### Fixed

- EVPN managed netdevs: keep an unconfigured bridge while a VXLAN, VLAN
  upper or operator port depends on it. `rbgp evpn managed-netdevs` names
  the blocker. If the wrong kind of link occupies a required bridge or VRF
  name, removing or replacing it lets the daemon retry child creation without
  a restart.
