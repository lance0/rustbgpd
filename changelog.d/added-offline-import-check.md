### Added

- `rustbgpd --check-mrt FILE [CONFIG_PATH]` shows which recorded routes of each
  neighbor a config would accept, and why it rejects the others, before any
  member connects. It reads received BGP messages in MRT `BGP4MP` format, as
  BIRD records them, and runs them through the daemon's own import checks and
  policy without starting a session. `--json` gives the same report as JSON. It
  covers IPv4 and IPv6 unicast import only: no RPKI or ASPA state, no prefix
  limits, no neighbors in dynamic ranges, no export. When the recording has the
  member's OPEN and End-of-RIB, it follows graceful-restart refresh rules; if a
  refresh removes routes without that evidence, it reports `partial`. See
  [the how-to](../docs/how-to/offline-import-check.md).
