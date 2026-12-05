### Changed

- A failed export-policy reload now restores a cohort of two or more members
  through the same bounded clean transition the forward reload commits in,
  including RFC 7947 route-server control communities. A route-server cohort
  whose changed routes carry control communities is restored in one RIB
  command instead of one whole-table resync per member. If the clean restore
  hands the cohort back before it moves any member, the rollback sends the
  authoritative restore once, and the handoff counts its cause under
  `bgp_rib_paced_fallback_total{job="clean_transition"}`. A clean restore
  that fails, or a handoff that reports a moved member, leaves the rollback
  ambiguous, as a failed authoritative restore does.
