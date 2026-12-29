### Fixed

- Export explain without a source selector now states that it reports one
  selected candidate, not every path an ORR or Add-Path peer can receive. The
  response and `--json` explain output carry the effective
  `add_path_send_max`, and `rbgp rib advertised --explain` prints a line
  pointing to `--source-peer` and `--source-path-id` when a stopped unsourced
  best still leaves other Add-Path paths sendable, even at a cap of one.
  A full outbound prefix limit blocks every path of a new prefix, so there
  is no hint in that case. See
  [explain route decisions](../docs/how-to/explain.md).
- `rustbgpd-mcp` now reports `add_path_send_max` in `rbgp_explain_export`
  when the daemon reports a nonzero limit. A denial applies to the selected
  path. Another path can still reach the peer even when the limit is one.
