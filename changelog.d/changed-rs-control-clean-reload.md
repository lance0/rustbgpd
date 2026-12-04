### Changed

- An export-policy reload of a route-server cohort no longer falls back to
  per-member resyncs when a changed route carries RFC 7947 route-server
  control communities, standard or large. The clean transition carries those
  routes through shared rules and keeps each client's suppression, prepends
  and community scrub, so tagged routes no longer force a whole-table resync
  per client. If a route's control communities differ between the current
  and destination groups, the reload hands off before anything is sent and
  counts
  `bgp_rib_paced_fallback_total{job="clean_transition",cause="rs_control_changed"}`.
  The authoritative batch path still applies such cohorts per member.
