### Fixed

- After a planned restart, a client with a table of its own could miss the
  routes of one address family until the end of the
  [restart window](../docs/reference/configuration.md#planned-restart-window),
  although no neighbor was waited for in that family. It happened when session
  collisions let rustbgpd send both IPv4 and IPv6 early, another restarting
  neighbor connected before the client had its second table, and a dataset
  refresh then changed one of its routes in the family that had to wait again.
  A slow client that was still owed changes of the other family, withdrawals
  included, could wait for them in the same way.
  **Operator-visible:** a client that sends prefix filters (ORF) or has an ORR
  vantage gets the second table at once. Affected: v0.84.0 to v0.90.4.
