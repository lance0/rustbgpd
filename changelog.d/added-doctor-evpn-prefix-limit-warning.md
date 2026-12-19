### Added

- `rbgp doctor` now warns (`peer.<address>.evpn_prefix_bound`) when an enabled iBGP neighbor or route-reflector client configures (or negotiates) EVPN (`l2vpn_evpn`) without an effective `max_prefixes_l2vpn_evpn` (direct or inherited from a peer group) or aggregate `max_prefixes` limit, regardless of whether the session is currently Established; administratively disabled peers are skipped.
