### Changed

- `bgp_max_prefix_exceeded_total` uses `peer`, `family` and `stage` as in
  `bgp_max_prefix_usage`, excluding per-prefix Add-Path receive caps. Editing
  a bound keeps the count; removing and re-adding resets it.
