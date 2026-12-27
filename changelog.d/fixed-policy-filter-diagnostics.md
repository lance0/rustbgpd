### Fixed

- `rbgp policy check` now suggests how to match community sets and prefix
  lengths, write integer comparisons, and supply missing AS numbers in
  prepend tests. Failed removal assertions explain why `remove community *`
  keeps well-known communities.
