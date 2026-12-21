### Fixed

- A reload no longer sends a connected neighbor a route that both the old and
  the new configuration deny. This could happen for a moment when one reload
  changed the neighbor's export policy together with its conditional
  advertisements or with a dataset that either of them reads, and the same
  dataset case could also accept a denied route from the neighbor. Policy
  catalog edits, config transactions and peer group changes had the
  conditional advertisement problem too. The old
  conditional advertisement now stays in force until the new policy is in
  place, and new dataset contents arrive together with the policies that read
  them.
- When a reload changes a dataset and also changes the policy, conditional
  advertisements or export settings of a neighbor that reads it, the affected
  policies are installed again, which rebuilds their update-group tables. A
  condition that reads the dataset then takes effect at once instead of after
  `settle_time`. Policy counters continue when the rules did not change. Other
  dataset changes, including those in a reload that only adds neighbors, are
  still applied in place.
