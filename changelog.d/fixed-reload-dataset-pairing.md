### Fixed

- A reload that changes a dataset and also changes a connected neighbor's
  policy no longer runs the new policy on the old dataset contents. The
  neighbor could be sent a route, or have a route accepted from it, that both
  configurations denied. The same applied to a neighbor being removed while its
  conditional advertisement read the changed dataset. In these reloads the
  affected policies are installed again with the new contents, which rebuilds
  their update-group tables; policy counters continue when the rules did not
  change. Other dataset changes, including those in a reload that adds a
  neighbor, are still applied in place.
