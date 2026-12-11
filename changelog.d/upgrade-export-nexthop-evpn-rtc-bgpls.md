### Upgrade notes

- Export policies that set `set_next_hop` (TOML) or `set next-hop` (`.rpol`)
  are now rejected at config load, SIGHUP reload and API policy commit when
  reachable on an EVPN (`l2vpn_evpn`) peer (both `"self"` and explicit IP
  addresses) or when `set_next_hop = "self"` is reachable on an RTC (`rtc`) or
  BGP-LS (`linkstate`, `linkstate_vpn`) peer. Previously, `"self"` was silently
  dropped on export for those families and explicit IP addresses rewrote EVPN
  next hops away from the VNI/label-binding PE/VTEP. To migrate a shared export
  policy, bind it only to unicast peers, guard the term in `.rpol` with
  `route.family == ipv4-unicast` or `route.family == ipv6-unicast`, or use an
  explicit IP address where an RTC or BGP-LS next-hop override is intended
  ([configuration reference](../docs/reference/configuration.md#route-modifications-set-actions)).
