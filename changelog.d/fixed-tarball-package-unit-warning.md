### Fixed

- The package post-install script warns, without failing, when a tarball unit
  in `/etc/systemd/system` still starts `/usr/local/bin/rustbgpd`. The
  deployment guide now covers the switch from tarball units to the package,
  including the dpkg configuration question for installs without a terminal.
