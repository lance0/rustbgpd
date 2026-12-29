### Changed

- A neighbor or client can no longer fill the log by repeating one action.
  Received ROUTE-REFRESH, Begin-of-RIB-Refresh, End-of-RIB-Refresh and
  End-of-RIB markers, failed gRPC mTLS handshakes, failed or slow `/readyz`
  requests, connections refused by TTL security or TCP-AO, and dropped BMP
  Loc-RIB events log at most one line per second for each kind; `suppressed`
  counts the rest. Routes that cannot be encoded for a peer warn at the first
  and then each power-of-two route per session. More than ten connections from
  one peer in ten seconds log at DEBUG after one WARN, and one line has their
  number when the ten seconds end. A failed FIB plan logs one line for each
  action, with the number of routes in `routes`. See
  [Operations](../docs/reference/operations.md#key-log-messages).
- Some log levels changed. A panic of a BFD, BMP, FIB, BLACKHOLE or RA task, of
  the metrics thread, or of an ended connection's writer now logs at ERROR
  instead of WARN. A connection aborted by the remote before accept logs at
  WARN instead of ERROR. A server restart canceled by shutdown and the closing
  of the BGP listener log at INFO, and an API query its caller abandoned logs
  at DEBUG, instead of WARN.
