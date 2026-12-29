### Changed

- `bgp_max_prefix_exceeded_total` now carries `peer`, `family` and `stage`.
  `family` and `stage` use the same values as `bgp_max_prefix_usage`, naming
  the bound that was breached; the per-prefix Add-Path receive cap is still
  excluded. Each bound starts at zero. Changing its value keeps the count.
  Removing the bound drops its series. Adding it again starts at zero.
