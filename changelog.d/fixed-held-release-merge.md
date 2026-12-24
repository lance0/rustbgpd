### Fixed

- After a planned restart, clients that connect before the first awaited
  neighbor, or while the held routes are being sent, can receive large
  routing tables sooner. The RIB no longer sorts all previously sent
  routes again for each page of the table.
