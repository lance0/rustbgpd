### Added

- **Linux alpha:** [`[[fib_tables]].policy`](../docs/reference/configuration.md#fib-route-limits)
  (`rbgp fib-table set --policy`) filters installs only. Above 128 rejections
  `rbgp rib fib --reason policy_denied` shows samples and a total.
