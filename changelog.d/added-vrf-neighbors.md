### Added

- **Alpha, Linux only:** BGP neighbors can run inside a Linux VRF. Give a
  `[[neighbors]]` entry the name of a `[[vrfs]]` entry with `vrf`. Its routes
  stay in a RIB of their own, so several VRFs and the global table can each
  have a neighbor at the same address. A `[[fib_tables]]` entry with `vrf`
  installs the routes in the table of the VRF. A reload can add or remove a VRF
  with its neighbors. Use `--vrf` with `rbgp neighbor` and `rbgp rib`. See
  [BGP neighbors in a VRF](../docs/reference/configuration.md#bgp-neighbors-in-a-vrf)
  for the limits.
