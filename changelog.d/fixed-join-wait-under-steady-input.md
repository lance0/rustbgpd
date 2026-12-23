### Fixed

- A client that joins a route server or route reflector while routing updates
  never pause no longer waits indefinitely for its first routes. If the
  table of its update group is ready and
  [goes out in pages](../docs/reference/rib-lifecycle.md#session-comes-up),
  it now joins after a bounded number of RIB turns. Clients with Add-Path send,
  an outbound prefix limit or one of the BGP Roles `route_server_client`,
  `customer` and `peer` still wait for a pause.
