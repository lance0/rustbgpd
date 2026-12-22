### Fixed

- Native packages now own their `/usr/share/rustbgpd` and
  `/usr/share/doc/rustbgpd` directories, so removing an RPM package no longer
  leaves empty directories behind. The release tarball and native package
  documentation also ship the host-network container unit at
  `share/systemd/rustbgpd-container.service` and
  `/usr/share/doc/rustbgpd/examples/rustbgpd-container.service`.
