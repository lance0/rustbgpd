### Fixed

- After a planned restart, a neighbor that connected while route selection
  still waited for End-of-RIB could receive routes of the waiting address
  family too early if a reload changed its export policy during the wait. The
  same could happen to any neighbor when the RIB had no memory left to record
  what it sent. Those routes are now held until the wait ends.
