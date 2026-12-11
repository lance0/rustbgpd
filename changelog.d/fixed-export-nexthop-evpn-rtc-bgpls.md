### Fixed

- Export `set_next_hop` / `.rpol` `set next-hop` now rejects bindings reaching
  EVPN (`l2vpn_evpn`, for both `"self"` and explicit IP addresses) and rejects
  `set_next_hop = "self"` where it can reach RTC (`rtc`) or BGP-LS (`linkstate`,
  `linkstate_vpn`) at startup, reload and API commit, while keeping explicit IP
  overrides working on RTC and BGP-LS. Policy evaluation and explain share the
  same per-family rule, so EVPN never rewrites a route's VNI/label-bound next
  hop and explain no longer reports an inapplicable `"self"` action on EVPN,
  RTC or BGP-LS routes
  ([configuration reference](../docs/reference/configuration.md#route-modifications-set-actions)).
