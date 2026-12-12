### Fixed

- **Honor-knob reloads no longer fail healthy peers after silent sessions**:
  changing `honor_graceful_shutdown` or `honor_blackhole` no longer charges
  per-session timeouts against the walk's two-minute RIB budget. When many
  eBGP sessions are unresponsive at once, later healthy peers can still finish
  their RIB step while an unresponsive RIB still ends the walk after two
  minutes.
