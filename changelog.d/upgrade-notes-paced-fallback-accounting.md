### Upgrade notes

- `bgp_rib_paced_fallback_total` now counts a declined paced path, a restart,
  or a handoff to recovery. A successor may itself run in pages. For policy
  cohorts, `policy_inventory/dirty_proof_retired` records a discarded export
  proof after a dirty-row repair fails. Encoder drift or inconsistent retained
  lengths add one `policy_inventory/proof_state`. A fresh fenced probe can
  still succeed. A `committed` cohort adds no terminal fallback. Both
  `fallback_handoff` and
  `fallback_cleanup_error` add one `job="clean_transition"` event with the
  original cause. Continue using `bgp_rib_policy_transition_total` to track
  cleanup errors. Historical cohort outcomes cannot identify the original
  refusal cause.
  [Dashboard queries and compatibility series](../docs/reference/operations.md#upgrading-policy-transition-dashboards).
- `bgp_rib_outbound_owing_fallback_total` can read lower than on the previous
  release: it no longer counts closed receivers, repeat evictions of the same
  receiver, or refusals already handed to recovery.
