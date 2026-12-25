### Added

- `rbgp prepare-restart` prepares the running daemon for a planned restart.
  For 5 minutes, the next SIGTERM or SIGINT closes static neighbors that have
  plain graceful restart (RFC 4724) without a NOTIFICATION, so they keep the
  routes until the daemon is back. Before, only neighbors with notification
  graceful restart (RFC 8538) kept them.
  **Operator-visible:** the command lists which neighbors keep the routes, for
  how long, and why the others don't, and says by when the daemon must be back.
  If the 5 minutes had run out at the stop, the log says so. Run
  `rbgp prepare-restart && systemctl restart rustbgpd`; `--cancel` ends it.
  With BFD, the last AdminDown packet is sent three times on such a stop, which
  makes it 40 ms longer.
  Without the command, every stop is as before. `rbgp shutdown` never uses it.
  [Details](../docs/reference/operations.md#planned-restart-keeping-routes-at-plain-graceful-restart-neighbors).
