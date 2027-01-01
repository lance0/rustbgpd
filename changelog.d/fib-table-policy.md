### Added

- **Alpha.** Linux routers can keep a full Loc-RIB and install selected prefixes with
  [`[[fib_tables]].policy`](../docs/reference/configuration.md#fib-route-limits)
  or `rbgp fib-table set --policy`. `rbgp rib fib --reason policy_denied`
  shows examples and the total when the table rejects more than 128 routes.
  The filter covers only the kernel: neighbors still learn rejected routes
  that the export policy permits. Rejected routes don't slow updates of the
  permitted ones. On a running daemon, load the policy file
  and name it on the table in two separate reloads.
  `rbgp config check FILE` runs the local `rustbgpd --check` beside `rbgp`.
  Repeat `--policy` on each `rbgp fib-table set` to keep the filter. Upgrade
  the daemon before using `--policy`: older daemons ignore the field and may
  install the table without the filter.
