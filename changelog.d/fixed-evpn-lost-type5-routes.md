### Fixed

- Type 5 routes and their neighbor entries come back after the kernel drops
  them. Taking the L3VXLAN device down and up, moving it out of its VRF and
  back, or an `ip route flush` removed them from the kernel, but the daemon
  still counted them as installed. The VRF stayed without those routes until
  each one was announced again or the daemon restarted. In v0.87.0, taking
  the L3VXLAN device down for a moment is enough. The daemon now installs
  each wanted route and neighbor that the kernel no longer has: right after
  the device is back, or with the next periodic read, within a minute, if only
  the entries were deleted. While the kernel refuses an entry, for example
  because IPv6 is off on the device, each read tries it again. It does not
  replace another program's entry. If another program's route has the same
  prefix but a different metric, ours is added next to it, as with a first
  install.
  `rbgp`, the API and `evpn_ip_vrf_installed_routes` leave a lost route out
  until it is back.
