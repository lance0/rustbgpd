### Changed

- `bgp_rib_paced_fallback_total` now counts why an authoritative export-policy
  change or rollback could not move a cohort together. One refusal counts once,
  regardless of how many peers use the fallback. Policy and route handling are
  unchanged.
