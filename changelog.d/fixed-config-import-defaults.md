### Fixed

- `rbgp config import` preserves BIRD route-server community handling,
  BIRD and FRR hold times, and GoBGP's default of no graceful restart.
  GoBGP prefix limits now count announcements before policy, including
  rejected prefixes. Text and JSON reports flag differences that can
  change session negotiation or the routes a neighbor receives.
