### Fixed

- EVPN IP-VRF route series now follow runtime changes: observed and
  installed gauges use the live operator name and are removed when the
  IP-VRF is deleted, instead of keeping a stale value or falling back to the
  numeric L3VNI. Labels and the live VRF set come from the pass's configured
  definitions, so a VRF whose readiness read failed keeps its gauges and its
  filtered deltas still count. The filtered counter keeps its last value, as
  counters do.
