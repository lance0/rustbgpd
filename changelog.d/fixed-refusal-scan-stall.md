### Fixed

- A withdrawal no longer reads every route that any client could not be sent,
  for example because its UPDATE is too long. The router looks up only the
  withdrawn routes. An End-of-RIB from a neighbor that did not restart no
  longer reads them either. With many such routes, a neighbor could hold up
  the router with a few small UPDATEs.
