### Fixed

- The package restart notice now asks you to compare `rbgp health` with
  `/usr/bin/rustbgpd --version`. Both show `-rc.N` for a release candidate,
  while the package manager shows `~rc.N`.
  The notice includes each unit's runtime directory in the config check
  and its default socket in the health command.
