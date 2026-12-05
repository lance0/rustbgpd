### Changed

- `bgp_rib_paced_fallback_total` now counts why an authoritative export-policy
  change or rollback could not move a cohort together. A refused cohort counts
  once per batch command, not once per peer or once for the entire reload.
  Policy and route handling are unchanged.
