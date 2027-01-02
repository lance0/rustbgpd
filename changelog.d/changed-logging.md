### Changed

- Check `suppressed` on repeated refresh, End-of-RIB, gRPC mTLS, slow or
  failed `/readyz`, TTL security, TCP-AO and dropped BMP Loc-RIB messages.
  Encoding warnings follow powers of two per session, family and cause.
- After ten connections per peer in ten seconds expect one WARN then DEBUG.
  Send errors and send-hold expiry fall to DEBUG until Established. Failed FIB
  plans log `routes` once per action. `starting rustbgpd` counts undiscovered
  interface peers.
- RIB `received End-of-RIB`, `handling route refresh request` and `beginning
  enhanced route refresh` move to DEBUG. Sessions still log received markers
  at INFO. DEBUG `malformed UPDATE captured in full` includes decode resets
  (`nlri_involved` can be `none`).
- Panic levels: ERROR for BFD, BMP, FIB, BLACKHOLE, RA, metrics and
  disconnected writers; WARN for connected writers. Expect WARN on remote
  abort before accept, INFO on listener close, restart cancellation at
  shutdown and dropped local connections, DEBUG on abandoned RIB queries.
  Prepared stops replace `by our settings` with `in this many seconds at
  most`.
- Unknown-peer warnings suggest checking the BGP source address.
