### Changed

- Repeated messages carry a `suppressed` count for refresh and End-of-RIB
  markers, gRPC mTLS failures, slow or failed `/readyz` checks, TTL security
  and TCP-AO refusals and dropped BMP Loc-RIB events. Encoding warnings
  appear at powers of two per session, family and cause. See
  [Operations](../docs/reference/operations.md#key-log-messages).
- After ten connections from one peer in ten seconds, connection messages
  drop to DEBUG after one WARN. A failed FIB plan logs once per action with
  the route count in `routes`. `starting rustbgpd` counts interface-only
  neighbors before discovery.
- The RIB messages `received End-of-RIB`, `handling route refresh request`
  and `beginning enhanced route refresh` moved from INFO to DEBUG. Sessions
  still log received markers at INFO. At DEBUG, `malformed UPDATE captured
  in full` includes decode errors that reset sessions. `nlri_involved` can
  be `none`.
- BFD, BMP, FIB, BLACKHOLE, RA, metrics and writer panics moved from WARN
  to ERROR. Remote aborts before accept moved to WARN. Listener close,
  restart cancellation on shutdown and connections dropped from this host
  log at INFO. Abandoned RIB queries log at DEBUG.
- During a connection storm, send failures and send-hold expiry also drop
  to DEBUG until Established. A prepared stop logs `in this many seconds
  at most` instead of `by our settings`.
