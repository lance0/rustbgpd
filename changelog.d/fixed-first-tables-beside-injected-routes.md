### Fixed

- After a planned restart, routes that the RIB already has in the address family
  that still waits no longer make new clients get the ready family in one long
  step. These are injected routes, and routes from a neighbor that nobody waits
  for and that connects first. New clients now get the ready family in pages,
  injected blackhole and host routes before the wait ends, and the other routes
  of the waiting family when it ends.
