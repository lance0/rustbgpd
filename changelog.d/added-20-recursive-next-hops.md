### Added

- **Linux alpha:** resolve non-direct `[[fib_tables]]` next hops with
  `resolve_via_table`, `rbgp fib-table set --resolve-via-table` or
  `FibTableConfig.resolve_via_table` in `SetFibTableRequest.table`. Omit to
  disable. Use `1..=254` or `256..=4294967295`, not 0 or 255 (`local`). The
  lookup can use `table_id` itself but never a default route. `rbgp rib fib`
  shows the gateway installed on its interface (`onlink` in `ip route`).
  Unreachable hops show `unresolved` and trigger a log entry.
- `bgp_fib_next_hop_lookup_failing` and doctor `fib.next_hop_lookup` flag
  lookup failures. Routes keep their last gateways.
