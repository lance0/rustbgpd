### Upgrade notes

- gRPC clients of `GetPolicyStats` with `allow_partial` read
  `incomplete_peers` (field 4, `peer_address` and `peer_interface`) instead
  of `incomplete_peer_addresses`, whose field number 3 and name are now
  reserved. A client built against the old schema sees an empty list from a
  new daemon.
- Scripts that read `rbgp policy explain --direction import` JSON match
  `afi_safi` against `ipv4_unicast` or `ipv6_unicast` instead of the kebab
  spellings, read standard communities as `"high:low"` strings or
  well-known names instead of numbers, and treat an absent
  `set_local_pref`, `set_med`, `set_next_hop` or `as_path_prepend` as unset.
