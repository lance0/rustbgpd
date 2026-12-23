### Fixed

- A client that joins a route server or route reflector while routing updates
  never pause no longer waits indefinitely for its first routes or End-of-RIB.
  If the table of its update group is ready and
  [goes out in pages](../docs/reference/rib-lifecycle.md#session-comes-up),
  it joins after a bounded number of RIB turns and gets End-of-RIB even when
  routes keep changing between its pages. Before, a client of a single-best
  group could hold its whole table and never get the marker while such changes
  lasted. Clients with an outbound prefix limit still wait for a pause, and so
  do clients without Add-Path that have one of the BGP Roles
  `route_server_client`, `customer` and `peer`.
