### Fixed

- The `evpn_ip_vrf_origination_suppressed_total` documentation now lists
  all three emitted reasons: `not_ready`, `family_mismatch`, and
  `invalid_overlay_index`, which the daemon already emits when an ESI
  overlay index is required but missing. The metric's help text, the
  `add_evpn_ip_vrf_origination_suppressed` doc, and the operations
  reference previously omitted the third reason, so an operator seeing
  the suppression could not find what it meant. The RIB actor
  work-unit labels also now come from a typed enum with byte-identical
  label values, and the duplicated recovery-cause enum was removed in
  favor of the shared one.
