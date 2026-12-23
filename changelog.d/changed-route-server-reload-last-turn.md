### Changed

- The last turn of an export policy reload for a route-server group no longer
  indexes the control communities of the whole new table; each build page
  indexes its own routes. If the new policy denies more paths than there are
  routes, that turn now moves only as many clients as it has room to record
  the denied paths for, at least one. The others keep their old policy until
  their own step and count as `ineligible_shape` under
  `authoritative_cohort` in `bgp_rib_paced_fallback_total`.
