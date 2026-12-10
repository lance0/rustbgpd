### Fixed

- Replaced eager full-model step cloning in the EVPN runtime plan decomposer
  with a lazy delta-backed `DecomposedPlan` and in-place single-row validation
  for IP-VRF and Ethernet Segment redefines, reducing decomposition work and
  memory from O(R × M) to O(M + R) for R redefined rows across M committed rows.
