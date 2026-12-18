### Added

- `bgp_next_hop_ownership_blocked_total{peer,reason}` counts every unicast
  announcement rejected by the strict-peer pre-policy NEXT_HOP ownership gate
  (ADR-0107), independently of the per-connection WARN schedule. `reason` is
  the existing bounded vocabulary `foreign_next_hop`,
  `unverified_link_local_companion`, or `unscoped_link_local`. Non-negotiated
  `MP_REACH_NLRI` and scoped-peer body NLRI warnings remain log-only. See
  [NEXT_HOP ownership](../docs/reference/configuration.md#next_hop-ownership-enforcement-next_hop_ownership-adr-0107)
  and [key metrics](../docs/reference/operations.md#key-metrics-to-watch).
