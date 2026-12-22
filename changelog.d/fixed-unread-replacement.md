### Fixed

- A Graceful Restart helper could keep a deleted blackhole route, host
  route or injected FlowSpec rule until End-of-RIB if it disconnected
  before reading a replacement. If the replacement disappears too,
  rustbgpd now withdraws the stale route during the planned restart hold.
