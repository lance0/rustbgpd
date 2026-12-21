### Fixed

- When a generation reload changes export policy with `remove_private_as` or
  `local_ipv6_nexthop`, the first UPDATE now uses the matching settings. A
  neighbor could previously receive a private AS or a removed next hop before
  the outbound refresh corrected it.
