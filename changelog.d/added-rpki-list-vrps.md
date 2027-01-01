### Added

- `RpkiService.ListVrps` and `rbgp rpki list [PREFIX] [--below] [--origin-asn N]`
  page the effective VRP table ordered IPv4 before IPv6, then prefix address,
  prefix length, origin ASN, and max length. `PREFIX` selects VRPs covering it;
  `--below` selects entries equal to or more specific than it; `--origin-asn`
  accepts AS0 as a real filter value. Each page is built from one immutable
  snapshot off the async threads, and continuation tokens name the table
  version: a table change returns `ABORTED` with reason `WALK_INVALIDATED`, and
  the CLI says to start again.
  An AS-only filter with no matches can return an empty page with a token
  rather than scan the whole table. A missing authoritative VRP table reports
  that state instead of an empty list.
