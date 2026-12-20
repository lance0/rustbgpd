### Fixed

- After a BGP-LS topology change alters an Optimal Route Reflection (ORR) vantage's
  next-hop distances, the RIB now paces outbound table resyncs to one affected ORR
  client per actor turn at the existing resync backlog cadence instead of rebuilding
  every affected client synchronously in a single turn. Ordinary route changes and
  withdrawals still reach waiting ORR clients promptly when queue headroom allows
  without starving the pending resync. This pacing also covers dirty and forced
  ORR clients when a selection-deferred family (such as BGP-LS after a planned
  restart) releases, keeping each client's End-of-RIB behind its routes.
