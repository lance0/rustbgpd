### Fixed

- EVPN IP-VRF route series now follow runtime changes: observed and
  installed gauges use the live operator name and are removed when the
  IP-VRF is deleted, instead of keeping a stale value or falling back to the
  numeric L3VNI. The filtered counter keeps its last value, as counters do.
