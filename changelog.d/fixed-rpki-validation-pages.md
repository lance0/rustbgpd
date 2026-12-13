### Fixed

- Large RPKI origin-validation changes now let the RIB answer queries and
  process updates between batches. During convergence, different prefixes
  can reflect different snapshots. Before choosing a route for a changed
  prefix, the RIB checks all its paths against the new snapshot. A growing
  validation range can report `job="vrp_validation",cause="lag"` in
  `bgp_rib_paced_fallback_total`.
