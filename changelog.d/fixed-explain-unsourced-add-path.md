### Fixed

- Export explain without a source selector now states that it reports one
  selected candidate, not every path an ORR or Add-Path peer can receive. The
  response and `--json` explain output carry the effective
  `add_path_send_max`, and `rbgp rib advertised --explain` prints a line
  pointing to `--source-peer` and `--source-path-id` when a stopped unsourced
  best still leaves other Add-Path paths sendable and the effective cap is
  above one. See
  [explain route decisions](../docs/how-to/explain.md).
