### Added

- `RibService.ListNextHops` (outside v1, `sensitive_read`) and
  `rbgp nexthop [ADDRESS] [--unreachable]` show the next-hop tracker and
  recursive FIB resolver: state with reason, table origin, resolved gateways
  and interfaces, metric, last change, and dependent route counts. The
  tracker counts observed candidate paths across unicast and VPN; resolver
  rows count projected routes per table. An exact address also lists up to
  eight prefixes. `--json` follows
  every page and prints `tracking_enabled` and `entries`. With tracking off,
  human output says so and still lists recursive-resolver entries.
