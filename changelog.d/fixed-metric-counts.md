### Fixed

- `bgp_rib_dirty_resync_total` counts a tick that leaves a paused initial
  update-group replay as `still_dirty`, no longer as `owing`.
- `bgp_rib_outbound_prefix_limit_actor_duration_seconds{operation="recovery"}`
  includes the recovery batches that stop because the next route group exceeds
  the free room under the limit.
- EVPN metrics no longer keep series of objects that are gone. The series of a
  segment (`evpn_es_ac_gate`), an IP-VRF (`evpn_ip_vrf_originated_routes`) and
  an L2VNI (`evpn_duplicate_mac_*`) leave with it, and
  `evpn_ip_vrf_remote_prefix_drops` and `evpn_l2_remote_route_drops` have a
  series only for a reason with current drops.
- Hosts can no longer create an unlimited number of `evpn_duplicate_mac_*`
  series: at most 256 MACs have their own `mac` value, and the others share
  `mac="_other"`.
