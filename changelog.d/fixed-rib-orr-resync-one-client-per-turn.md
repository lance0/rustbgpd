### Fixed

- After a BGP-LS topology change alters an Optimal Route Reflection (ORR) vantage's
  next-hop distances, the RIB now paces outbound table resyncs to one affected ORR
  client per actor turn at the existing resync backlog cadence instead of rebuilding
  every affected client synchronously in a single turn. Ordinary route changes and
  withdrawals still reach waiting ORR clients promptly when queue headroom allows
  without starving the pending resync. Releasing a selection-deferred BGP-LS family
  still resyncs affected clients that negotiated BGP-LS together in one turn.
