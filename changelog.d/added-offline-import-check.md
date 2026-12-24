### Added

- `rustbgpd --check-mrt FILE [CONFIG_PATH]` shows how many recorded routes of
  each neighbor a config would accept, and how many it rejects for each reason,
  with examples, before any member connects. It reads received BGP messages in
  MRT `BGP4MP` format, as BIRD records them, and runs them through the daemon's
  own import checks and policy without starting a session. `--json` gives the
  same report as JSON. It covers IPv4 and IPv6 unicast import only: no RPKI or
  ASPA state, no prefix limits, no neighbors in dynamic ranges, no export. If a
  route refresh removes routes and the recording has neither the member's OPEN
  nor an earlier End-of-RIB, the result is `partial`. See [the
  how-to](../docs/how-to/offline-import-check.md).
