### Changed

- Repeated log messages now include a `suppressed` count. Each session logs
  received ROUTE-REFRESH, Begin-of-RIB-Refresh and End-of-RIB-Refresh, and
  sent and received End-of-RIB, at most once per second per kind and family.
  Similar limits apply to failed gRPC mTLS handshakes, failed or slow `/readyz`
  requests, TTL security or TCP-AO refusals and dropped BMP Loc-RIB events.
  For route encoding errors that warn, look for the first and then each
  power of two per session, family and cause. More than ten connections from
  one peer in ten seconds log at DEBUG after one WARN, and one line has their
  number when the ten seconds end. A failed FIB plan logs one line for each
  action, with the number of routes in `routes`. See
  [Operations](../docs/reference/operations.md#key-log-messages).
- Some log levels changed. A panic of a BFD, BMP, FIB, BLACKHOLE or RA task, of
  the metrics thread, or of an ended connection's writer now logs at ERROR
  instead of WARN. A connection aborted by the remote before accept logs at
  WARN instead of ERROR. Closing the BGP listener and skipping a restart
  after backoff because shutdown began log at INFO. A server that exits
  during shutdown can still log at WARN. Abandoned RIB queries log at DEBUG.
- Update INFO log filters: the RIB messages `received End-of-RIB`,
  `handling route refresh request` and `beginning enhanced route refresh`
  moved to DEBUG. The session still logs the received markers at INFO.
