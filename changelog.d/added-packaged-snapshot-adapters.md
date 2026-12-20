### Added

- Release archives now include the BIRD, FRR and GoBGP snapshot adapters in
  `share/ribsnap/`. Debian and RPM packages install them in
  `/usr/share/rustbgpd/ribsnap/`. Run them with Python 3 to prepare snapshots
  for `rbgp diff advertised` without a source checkout.
