### Added

- BMP collectors that monitor `rib_in_pre` now receive the retained IPv4
  and IPv6 unicast table on each connection, including routes that import
  policy rejected. Each complete family ends with End-of-RIB. Neighbors
  without `retain_pre_policy` still send live updates only.
