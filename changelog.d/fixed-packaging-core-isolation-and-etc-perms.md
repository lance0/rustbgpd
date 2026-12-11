### Fixed

- Added `--runtime-state-dir /var/lib/rustbgpd/%i` and
  `ExecStopPost=-... --release-core-isolation --runtime-state-dir /var/lib/rustbgpd/%i`
  to `examples/systemd/rustbgpd@.service` so templated instances release EVPN
  core-isolation links on exit just like `rustbgpd.service`.
- Prefixed the core-isolation `ExecStopPost=-` hook in both `rustbgpd.service`
  and `rustbgpd@.service` so a helper failure after a clean `rbgp shutdown`
  (or external `SIGTERM`/`SIGINT`) is recorded in the journal and retained in
  the receipt instead of triggering `Restart=on-failure` on the stopped daemon.
- Changed `/etc/rustbgpd` in native `.deb` and `.rpm` packages from
  `0750 root:rustbgpd` to `0750 rustbgpd:rustbgpd` (owned by the service user,
  with no group or other write) so both runtime config-mutating RPCs and
  commit-confirmed v3 journal writes (`Directory::validate_private()`) work out
  of the box without manual `chown` and survive `dnf upgrade` / `apt-get
  upgrade`.
