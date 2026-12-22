### Added

- `bgp_rpki_cache_records` counts IPv4 VRPs, IPv6 VRPs and ASPA customers
  per cache. `bgp_rpki_cache_record_drop` flags a loss of more than 10% in
  one accepted update. `rbgp doctor` and the shipped Prometheus alerts
  report [large losses and disagreements between caches](../docs/reference/operations.md#rpki-cache-loses-records)
  even when the merged table stays full. Validation is unchanged.
