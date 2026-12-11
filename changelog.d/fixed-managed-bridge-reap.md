### Fixed

- EVPN managed netdevs: keep an unconfigured bridge while a VXLAN, local
  upper or operator port depends on it, and a VRF while any slave remains.
  `rbgp evpn managed-netdevs` names a bridge blocker. Removing a wrong-kind
  link that blocked device creation lets the daemon retry without a restart.
