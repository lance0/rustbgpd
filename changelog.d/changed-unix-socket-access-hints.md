### Changed

- Refined the `rbgp` Unix-socket permission-denied hint to explain that the
  socket belongs to the daemon's user and to run `rbgp` with `sudo` or as
  that user, updated package upgrade notices in `postinstall.sh` to run
  `rustbgpd --check --strict` as the unit's user, and added consistent `sudo`
  prefixes to the systemd operational checks in
  [deployment.md](../docs/how-to/deployment.md).
