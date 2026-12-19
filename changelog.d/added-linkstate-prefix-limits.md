### Added

- Set `max_prefixes_linkstate` and `max_prefixes_linkstate_vpn` on a neighbor
  or peer group to limit accepted BGP-LS and BGP-LS VPN objects separately.
  Both limits default to unlimited. With `max_prefix_action = "block"`, use
  these keys instead of the aggregate `max_prefixes`, which that mode forbids.
  `rbgp doctor` now names the missing key for each family.
