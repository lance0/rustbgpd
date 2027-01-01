### Added

- `rbgp rib fib`, `rbgp fib-table list` and `rbgp doctor` now warn when no
  `ip rule` looks up a table in `[[fib_tables]]`. Its routes are installed, but
  traffic does not use them. The check covers IPv4 and IPv6 separately.
  `ListFibTables` has the answer in `lookups`.
  [Set up the rules](../docs/reference/configuration.md#forward-traffic-through-a-table).
- `rbgp doctor` now warns about BGP routes that are missing from Linux: a table
  at its `max_routes`, a route of another program for the same prefix, or a next
  hop that Linux cannot reach.
