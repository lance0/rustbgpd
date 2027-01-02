### Fixed

- The `.deb` exempts rustbgpd from automatic `needrestart` restarts via
  `/etc/needrestart/conf.d/rustbgpd.conf`. Restart it yourself after package
  or library upgrades.
- `install.sh --prefix` refuses directories it cannot verify are empty. Debian
  and RPM notices distinguish replacements from fresh installs.
