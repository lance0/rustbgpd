### Added

- **Alpha:** `[[fib_tables]]` can install BGP routes in the Linux `main` table
  with `table_id = 254`, so they work without an `ip rule`. The table needs
  `max_routes`, a metric and a named neighbor or peer group. Routes of other
  programs are never changed: for the same prefix theirs stays and ours is
  kept out. A default route from BGP needs `allow_default_route = true`.
  A BGP route cannot take over the path to your own neighbors or next hops.
  An own table stays the recommended setup.
  [Install into the main table](../docs/reference/configuration.md#install-into-the-main-table).
- `rbgp rib fib` names the route of the other program when one keeps a BGP
  route out: next hop, device, metric and protocol.
