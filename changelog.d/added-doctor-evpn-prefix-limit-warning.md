### Added

- `rbgp doctor` now warns (`peer.<address>.evpn_prefix_bound`) when an iBGP neighbor or route-reflector client negotiates or configures EVPN (`l2vpn_evpn`) without an effective `max_prefixes_l2vpn_evpn` (direct or inherited from a peer group) or aggregate `max_prefixes` limit.
