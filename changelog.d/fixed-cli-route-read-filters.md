### Fixed

- `rbgp rib` now rejects malformed `--large-community` values and
  `--origin-asn 0` instead of returning no matches or the whole table.
  Export explanations point to the per-peer best-path command. Root help
  documents the exit codes for lint checks and snapshot diffs, and command
  suggestions point to neighbor and route reads.
- `rbgp policy list` and `get` describe their named TOML policy scope.
  `policy chain show --neighbor` distinguishes an empty assignment from a
  neighbor with no effective policy.
