### Fixed

- After a planned restart, clients that connect before the first awaited
  neighbor, or while routes held for the restart are being sent, can receive
  large tables sooner. For each batch of the table, rustbgpd no longer sorts
  all previously sent routes again.
