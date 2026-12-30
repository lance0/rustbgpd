### Fixed

- Wire-derived labels on `bgp_notifications_received_total`,
  `bgp_update_malformed_causes_total`, and
  `bgp_evpn_nlri_discarded_by_type_total` now map reserved and unassigned wire
  values to `"other"` instead of creating a separate Prometheus series per
  value. Legacy Cease without a reason keeps `code="6", subcode="0"`.
  Session events still report the original NOTIFICATION code and subcode.
