### Fixed

- Type 5 routes and their neighbor entries come back after the kernel drops
  them. Taking the L3VXLAN device down and up, moving it out of its VRF and
  back, or an `ip route flush` removed them from the kernel, but the daemon
  still counted them as installed. The VRF stayed without those routes until
  each one was announced again or the daemon restarted. In v0.87.0, taking
  the L3VXLAN device down for a moment is enough. The daemon now installs
  each wanted route and neighbor that the kernel no longer has: right after
  the device is back, or with the next periodic read, within a minute, if only
  the entries were deleted. It does not replace another program's entry.
  `rbgp`, the API and `evpn_ip_vrf_installed_routes` leave a lost route out
  until it is back.
