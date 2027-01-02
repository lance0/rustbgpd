### Added

- **Linux alpha:** [install in `main`](../docs/reference/configuration.md#install-into-the-main-table)
  with `table_id = 254`, `max_routes`, metric and a peer or group. Defaults
  require `allow_default_route = true`. Peer and next-hop routes are protected.
  Other programs win conflicts; inspect `rbgp rib fib`. Prefer a separate table.
