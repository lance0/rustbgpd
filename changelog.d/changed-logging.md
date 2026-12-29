### Changed

- Repeated log messages are limited and carry a `suppressed` count. This covers
  route refresh and End-of-RIB markers, failed gRPC mTLS handshakes, `/readyz`
  failures, TTL security and TCP-AO refusals, and dropped BMP Loc-RIB events.
  See [Operations](../docs/reference/operations.md#key-log-messages).
- More than ten connections from one peer in ten seconds log at DEBUG after one
  WARN. A failed FIB plan logs one line for each action, with the number of
  routes in `routes`.
- Update INFO log filters: the RIB messages `received End-of-RIB`,
  `handling route refresh request` and `beginning enhanced route refresh` moved
  to DEBUG. The session still logs received markers at INFO.
- A panic of a BFD, BMP, FIB, BLACKHOLE, RA or metrics task now logs at ERROR
  instead of WARN. A connection aborted by the remote before accept logs at WARN
  instead of ERROR.
