### Fixed

- On Ubuntu, `needrestart` no longer restarts the daemon during an upgrade of
  its package or libraries, before you can run `rbgp prepare-restart`. The
  `.deb` now ships an exemption in `/etc/needrestart/conf.d/rustbgpd.conf`.
  Restart the daemon yourself after such an upgrade.
- `install.sh --prefix` stops if it cannot tell whether the directory is
  empty. A missing `find` could let it overwrite an existing installation.
- Debian and RPM packages no longer call a downgrade or reinstall an upgrade.
