### Changed

- Grouped single-best unicast peers can share a policy reload when a small
  export-denial inventory and each peer’s filtered-route history stay exact.
  The reload preserves split horizon, denial events and per-policy counters.
  **Operator-visible:** `bgp_rib_policy_transition_inventory_rejections_total`
  counts shared inventory rejections before authoritative apply.
