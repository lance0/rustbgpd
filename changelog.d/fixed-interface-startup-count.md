### Fixed

- The startup banner and `starting rustbgpd` log now count interface-only
  neighbors before discovery. A router configured only with these neighbors
  no longer reports zero peers at boot.
