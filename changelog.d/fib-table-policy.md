### Added

- **Linux alpha:** filter installs with
  [`[[fib_tables]].policy`](../docs/reference/configuration.md#fib-route-limits)
  or `rbgp fib-table set --policy`. The full Loc-RIB and exports remain
  unchanged. Rejections don't slow permitted updates. Above 128 rejections
  `rbgp rib fib --reason policy_denied` shows samples and a total. Upgrade
  the daemon first: 0.90.4 ignores the filter.
