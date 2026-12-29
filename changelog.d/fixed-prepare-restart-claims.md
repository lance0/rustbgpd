### Fixed

- `rbgp prepare-restart` no longer promises more time than a neighbor keeps the
  routes. With `llgr_stale_time` set, it added that time for each neighbor with
  long-lived graceful restart. FRR applies its own stale time as the limit, 0
  by default, and removed the routes when `gr_restart_time` ended. The shorter
  stale time now counts, and the shortest of a neighbor's families. The log
  line at the end of a prepared stop uses the same time.
- The command also shows what else applies to a neighbor that keeps the routes
  with `notification graceful restart`: `dynamic neighbor`, because the daemon
  can't connect to it again, and `routes installed in the kernel`, because
  traffic on the kept routes is lost while the daemon is down. The API and
  `--json` have the new fields `is_dynamic` and `kernel_routes`. See
  [planned restart](../docs/reference/operations.md#planned-restart-keeping-routes-at-plain-graceful-restart-neighbors).
