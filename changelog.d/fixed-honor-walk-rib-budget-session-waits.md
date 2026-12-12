### Fixed

- **Honor-knob reloads no longer charge session waits against the RIB budget**:
  changing `honor_graceful_shutdown` or `honor_blackhole` no longer counts
  per-session timeouts against the walk's two-minute RIB wait limit. When many
  eBGP sessions are unresponsive at once, later healthy peers that still owe an
  export update (for example after an earlier failed change) can still finish
  their RIB step. The walk still visits the remaining peers when the RIB stops
  answering; only the cumulative RIB wait across the walk is capped at two
  minutes.
