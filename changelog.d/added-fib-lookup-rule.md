### Added

- `rbgp rib fib`, `fib-table list` and `doctor` warn per family if no rule
  uses an installed table (`ListFibTables.lookups`). Doctor also flags route
  limits, conflicts and unreachable next hops.
