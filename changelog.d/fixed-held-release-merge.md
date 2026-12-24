### Fixed

- After a planned restart, clients that connect before the first awaited
  neighbor, or while routes held for the restart are being sent, can receive
  large tables sooner. rustbgpd no longer sorts all routes it already sent
  again for each batch of the table.
