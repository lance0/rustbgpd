### Added

- **Linux alpha:** `[[fib_tables]].resolve_via_table` (`--resolve-via-table`,
  `FibTableConfig.resolve_via_table` in `SetFibTableRequest.table`) resolves
  indirect hops. Omit to disable. Use `1..=254` or `256..=4294967295`,
  even `table_id` itself, not 0 or 255.
  Default routes never resolve hops. Check `rbgp rib fib` for `unresolved`.
  Failed lookups keep the last gateways and trigger `fib.next_hop_lookup`
  and `bgp_fib_next_hop_lookup_failing`.
