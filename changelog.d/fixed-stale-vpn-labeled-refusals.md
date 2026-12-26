### Fixed

- Retire `peer_unexportable` entries for live VPN and labeled unicast routes
  when export policy, suppression, or RT-Constrain filtering stops exporting
  them, at O(1) lookup cost per handled route (and linear in a grouped VPN
  resync).
  **Operator-visible:** re-permitting or re-subscribing a previously refused
  VPN or labeled route records a fresh `bgp_exact_export_rejections_total`
  refusal episode, and subsequent policy reloads no longer fall back with
  `bgp_rib_paced_fallback_total{cause="ineligible_shape"}` after all refused
  routes are filtered out.
