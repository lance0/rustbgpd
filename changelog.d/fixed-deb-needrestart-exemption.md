### Fixed

- On Ubuntu, `needrestart` no longer restarts the daemon during an upgrade of
  its package or libraries, before you can run `rbgp prepare-restart`. The
  `.deb` now ships an exemption in `/etc/needrestart/conf.d/rustbgpd.conf`.
  **Operator-visible:** restart the daemon yourself after such an upgrade.
