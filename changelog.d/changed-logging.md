### Changed

- Read `suppressed` on repeated refresh, End-of-RIB, gRPC mTLS, slow or failed
  `/readyz`, TTL security, TCP-AO and dropped BMP Loc-RIB messages. Encoding
  warnings appear at powers of two per session, family and cause. [Log
  reference](../docs/reference/operations.md#key-log-messages).
- After ten connections per peer in ten seconds, expect one WARN then DEBUG.
  Send errors and send-hold expiry also drop to DEBUG until Established.
  Failed FIB plans log once per action with `routes`. `starting rustbgpd`
  counts interface-only neighbors before discovery.
- RIB `received End-of-RIB`, `handling route refresh request` and `beginning
  enhanced route refresh` move to DEBUG; the session still logs received
  markers at INFO. DEBUG `malformed UPDATE captured in full` includes
  decode resets; `nlri_involved` can be `none`.
- BFD, BMP, FIB, BLACKHOLE, RA and metrics panics log at ERROR. A writer
  panic logs at ERROR after the connection ends, WARN while it is active.
  Expect WARN for remote abort before accept, INFO for listener close, shutdown
  restart cancellation and dropped local connections, DEBUG for abandoned RIB
  queries. Prepared stops replace `by our settings` with `in this many seconds
  at most`.
- Unknown-peer warnings suggest checking the BGP source address.
