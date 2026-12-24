### Added

- `bgp_rpki_cache_records` counts IPv4 VRPs, IPv6 VRPs and ASPA customers per
  cache. `bgp_rpki_cache_record_drop` is 1 while a cache's accepted record count
  remains more than 2% below its pre-drop baseline, and clears when it recovers.
  The metric goes away when the cache's data expires or is flushed, so an alert
  that clears can also mean that. A cache that suddenly sends an empty table
  counts as a loss. `rbgp doctor` and the shipped Prometheus alerts report
  [large losses and disagreements between caches](../docs/reference/operations.md#rpki-cache-loses-records)
  even when the merged table stays full. Validation is unchanged.
