### Upgrade notes

- The `seam` value `selection_release` of `bgp_rib_readiness_query_wait_seconds`
  is now `route_selection`, and the `/readyz` text
  `RIB selection-deferral release stalled` is now `RIB route selection stalled`.
  The old name covered graceful-restart sweeps, FlowSpec validation and local
  injection too. Change queries and log filters that match them. The metric is
  a diagnostic one outside the v1 inventory, and the cause `selection_release`
  of `bgp_rib_paced_fallback_total` does not change.
- `evpn_ip_vrf_remote_prefix_drops`, `evpn_l2_remote_route_drops` and
  `evpn_es_ac_gate` series disappear instead of staying at 0. Write a query
  that needs the 0 as `sum(...) or vector(0)`. Removing an IP-VRF drops its
  `evpn_ip_vrf_originated_routes` series. Removing or redefining an L2VNI drops
  its `evpn_duplicate_mac_*` series. At most 256 MACs per daemon have their
  own label. If none of those labels can be reused, look under `mac="_other"`.
