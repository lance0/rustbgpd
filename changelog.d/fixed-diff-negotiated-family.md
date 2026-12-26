### Fixed

- `rbgp diff advertised --family` now exits 2 if the peer did not negotiate
  the requested family, the session is down or the daemon cannot report
  negotiation. Without `--family`, comparing two empty tables also requires
  at least one negotiated family.
