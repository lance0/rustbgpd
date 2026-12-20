### Fixed

- Linux general FIB projection now bounds per-`(table, reason)` status rows for
  filter rejections (`peer_not_allowed`, `next_hop_family_unsupported`,
  `link_local_next_hop_scope_missing`, and `next_hop_unspecified`) to the first
  128 examples from the ordered RIB walk, eliminates linear table-name scans
  when building FIB status, and keeps exact totals in
  `bgp_fib_routes_rejected_total` and in `ListFibRoutes` / `rbgp rib fib`
  sampling metadata.
  **Operator-visible:** when projection rejections exceed 128 routes for a
  table and reason, `ListFibRoutes` and `rbgp rib fib` surface the first 128
  examples with `sampling` totals and print a `Sampling:` summary line in human
  output even without `--limit`.
