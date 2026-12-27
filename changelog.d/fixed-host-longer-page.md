### Fixed

- `rbgp rib --longer` now uses an exact lookup for IPv4 `/32` and IPv6
  `/128` filters instead of scanning unrelated prefixes. This also applies
  to received and advertised unicast routes.
