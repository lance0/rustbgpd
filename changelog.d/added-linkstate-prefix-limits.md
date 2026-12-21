### Added

- Limit accepted BGP-LS and BGP-LS VPN objects separately with
  `max_prefixes_linkstate` and `max_prefixes_linkstate_vpn` on a neighbor or
  peer group. Both limits default to unlimited. With
  `max_prefix_action = "block"`, use these keys instead of the aggregate
  `max_prefixes`, which that mode forbids. `rbgp doctor` now names the missing
  key for each family. The `bgp_max_prefix_usage`, `bgp_max_prefix_limit`,
  `bgp_max_prefix_headroom`, `bgp_max_prefix_blocking`,
  `bgp_max_prefix_blocked_total` and `bgp_max_prefix_warning_total` metrics
  now also report `family="linkstate"` and `family="linkstate_vpn"`.
