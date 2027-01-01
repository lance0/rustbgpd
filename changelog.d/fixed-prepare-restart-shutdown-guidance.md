### Fixed

- `rbgp prepare-restart` now names `systemctl restart rustbgpd` or
  SIGTERM/SIGINT and says that `rbgp shutdown` ends every session without the
  preparation, with `rbgp prepare-restart --cancel` to cancel it.
  `rbgp shutdown --help` states that it does not use a prepared restart. The
  daemon logs a warning when a shutdown discards a live preparation.
