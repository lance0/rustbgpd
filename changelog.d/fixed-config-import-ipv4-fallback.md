### Fixed

- `rbgp config import` now emits `disable_ipv4_unicast = true` for a neighbor
  whose translated families exclude IPv4 unicast, preventing the RFC 4760
  implicit IPv4 fallback from opening IPv4 on an IPv6-only session. FRR
  `no neighbor <peer> activate` lines are now applied instead of reported as
  untranslated.
