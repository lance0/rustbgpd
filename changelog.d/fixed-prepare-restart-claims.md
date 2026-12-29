### Fixed

- `rbgp prepare-restart` no longer promises more time than a neighbor keeps the
  routes. With `llgr_stale_time` set, it added that time for each neighbor with
  long-lived graceful restart. FRR applies its own stale time as the limit, 0
  by default, and removed the routes when `gr_restart_time` ended. The shorter
  stale time now counts, using the shortest across negotiated families.
  The log at the end of a prepared stop gives an upper bound on the time left.
- The command flags dynamic neighbors even when they keep no routes. Allow
  time for them to reconnect: the daemon cannot initiate the connection.
  It also flags `routes installed in the kernel` when a neighbor keeps routes
  with `notification graceful restart` but traffic on those routes is lost
  while the daemon is down. The API and
  `--json` have the new optional fields `is_dynamic` and `kernel_routes`;
  absence means the daemon does not report the field, and `--json` prints
  `null`. When `kernel_routes` is absent, the text says that the daemon does
  not report whether routes installed in the kernel go away at the stop. See
  [planned restart](../docs/reference/operations.md#planned-restart-keeping-routes-at-plain-graceful-restart-neighbors).
