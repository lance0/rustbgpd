### Fixed

- After a planned restart, a neighbor that connected while route selection
  still waited for End-of-RIB could get routes of the waiting address family
  too early, when a reload changed its export policy during the wait. The same
  could happen to any neighbor when the RIB had no memory left to record what
  it sent. Those routes now wait for the release.
