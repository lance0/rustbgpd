### Changed

- The authoritative export-policy batch, which applies a cohort after a clean
  transition hands off and every cohort a reload does not offer to the clean
  transition, now moves a route-server cohort together when changed routes
  carry RFC 7947 route-server control communities. It previously applied
  every member of such a cohort with its own whole-table resync. Each client
  keeps its suppression, prepends and community scrub. If a route's control
  communities differ between the current and destination groups, the batch
  applies the cohort per member and counts
  `bgp_rib_paced_fallback_total{job="authoritative_cohort",cause="rs_control_changed"}`.
  A route-server member held by selection deferral, or holding an
  exact-export refusal, still takes its own whole-table resync during such a
  move; each one counts
  `bgp_rib_paced_fallback_total{job="authoritative_cohort",cause="rs_control_member"}`.
