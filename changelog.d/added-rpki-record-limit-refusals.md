### Added

- `bgp_rpki_rtr_record_limit_refusals_total{cache,limit}` counts RTR sessions
  refused for exceeding [`max_records_per_cache`](../docs/reference/configuration.md#record-limits)
  (`limit="per_cache"`) or `max_records_total` (`limit="total"`), seeded at
  zero from startup for each configured cache and limit. The last accepted data
  is retained and the next connection asks for a full table. `rbgp doctor`
  flags a cache with refusals and names the offending limit.
