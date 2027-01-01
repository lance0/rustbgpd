### Added

- `rbgp rib fib`, `fib-table list` and `doctor` warn per family when no
  [lookup
  rule](../docs/reference/configuration.md#forward-traffic-through-a-table)
  uses an installed table. See `ListFibTables.lookups`. Doctor also flags
  route limits, conflicting rows and unreachable next hops.
