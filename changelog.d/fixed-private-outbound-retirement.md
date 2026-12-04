### Fixed

- An ordinary non-GR departure releases private advertised routes, the pending
  regroup baseline and export-policy denial history in pages, so the RIB can
  apply unrelated updates between pages. The new `source_departure_private`
  label of `bgp_rib_actor_work_duration_seconds` measures each page.
