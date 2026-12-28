### Fixed

- `rbgp config import` preserves BIRD route-server community handling,
  BIRD and FRR hold times, and GoBGP's default of no graceful restart.
  GoBGP prefix limits now count announcements before policy, including
  rejected prefixes. Text and JSON reports flag differences that can
  change session negotiation or the routes a neighbor receives.
- The text report now prints a `Defaults to check before cutover:` section,
  and JSON has a matching `defaults` array, even when the import is clean.
  These notes do not change the exit code.
- Refusals now include skipped-instance guidance and how to supply a missing
  local AS or neighbor, and the report explains that FRR `network` and
  `redistribute` entries originate routes rather than export policy.
