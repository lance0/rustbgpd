### Fixed

- A client that joins a route server or route reflector while routing updates
  never pause no longer waits indefinitely for its first routes. If its
  [table goes out in pages](../docs/reference/rib-lifecycle.md#session-comes-up),
  it now joins after a bounded number of RIB turns. Clients with Add-Path send,
  a BGP Role or an outbound prefix limit still wait for a pause.
