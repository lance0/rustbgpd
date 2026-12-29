### Fixed

- Local route export read-back for a per-client-best peer now reports the
  injected path's own stop: `export_policy` when that path was denied by
  export policy, and `export_rule` when conditional advertisement stopped it,
  whatever gate stopped the other candidate.
