### Fixed

- When a peer offers zero long-lived stale time, the restart gauges now
  stay active until the last family finishes, including any earlier
  retention window still running. `bgp_rib_prefixes` now counts retained
  paths on reconnect and reflects stale paths removed at End-of-RIB.
