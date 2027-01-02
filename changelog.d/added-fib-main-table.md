### Added

- **Linux alpha:** [install in
  `main`](../docs/reference/configuration.md#install-into-the-main-table)
  without `ip rule`. Set `[[fib_tables]]` `table_id = 254`, `max_routes`,
  metric and a neighbor or peer group. A BGP default route needs
  `allow_default_route = true`. BGP cannot replace routes to peers or next
  hops. Prefer a separate table.
- Other programs' routes win prefix conflicts. `rbgp rib fib` shows their next
  hop, device, metric and protocol.
