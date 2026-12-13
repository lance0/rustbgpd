### Fixed

- The package post-install script warns, without failing, when
  `/etc/systemd/system` holds a `rustbgpd` unit left by a tarball install that
  would keep starting the old binary. The deployment guide now documents the
  switch from tarball units and binaries to the package.
