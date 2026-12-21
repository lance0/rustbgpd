### Fixed

- A peer that offers zero long-lived stale time no longer appears to be
  restarting after its last retention window ends. `bgp_rib_prefixes` now
  counts retained paths on reconnect and reflects stale paths removed at
  End-of-RIB.
