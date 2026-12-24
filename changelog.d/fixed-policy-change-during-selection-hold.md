### Fixed

- After a planned restart, a neighbor that connected while route selection
  still waited for End-of-RIB could get routes of the waiting address family
  too early, when a reload changed its export policy during the wait. Those
  routes now wait for the release, as they do for other neighbors.
