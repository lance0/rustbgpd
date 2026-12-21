### Fixed

- A Linux unicast FIB table that exceeded `max_routes` could still receive
  route replacements or duplicate rejection rows when another configured
  table triggered an exact-prefix lookup during reconciliation. While a table
  is over its limit, routes already installed in it are no longer replaced
  and new ones are not added. Routes that stop being eligible are still
  withdrawn, and an installed route missing from the kernel is still restored.
  **Operator-visible:** a table over `max_routes` keeps its still-eligible
  routes unchanged, and `ListFibRoutes` / `bgp_fib_routes_rejected_total` no
  longer double-count a rejection.
