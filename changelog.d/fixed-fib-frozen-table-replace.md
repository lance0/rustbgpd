### Fixed

- A Linux unicast FIB table that exceeded `max_routes` could still receive
  kernel route replacements or duplicate rejection rows when another
  configured table triggered an exact-prefix lookup during reconciliation.
  The freeze now applies to every operation on that table, so its existing
  forwarding rows stay unchanged even when another table with a different
  peer filter rejects the same prefix during the same pass.
  **Operator-visible:** a table that exceeds `max_routes` keeps its existing
  forwarding rows unchanged, and `ListFibRoutes` /
  `bgp_fib_routes_rejected_total` no longer double-count that rejection.
