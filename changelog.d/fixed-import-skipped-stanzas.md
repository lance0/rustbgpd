### Fixed

- `rbgp config import` lists adjacent FRR route-map entries even without
  `!` separators. Refusals now explain unsupported instances and how to
  supply a missing local AS or neighbor. The report distinguishes route
  origination from export policy.
