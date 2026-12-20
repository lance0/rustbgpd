### Fixed

- Linux unicast FIB tables frozen at `max_routes` no longer receive kernel
  route replacements or duplicate rejection rows when another table triggers
  an exact-prefix fallback lookup during reconciliation: `FibIntent::merge_exact`
  now preserves frozen-table state and deduplicates projection drops, and
  `compute_fib_diff` enforces the freeze across all intent-driven operations.
  **Operator-visible:** a table that exceeds `max_routes` now keeps its
  existing forwarding rows unchanged even when a co-configured table with a
  different peer filter rejects the same prefix on the same reconcile pass,
  and `ListFibRoutes` / `bgp_fib_routes_rejected_total` no longer double-count
  that rejection.
