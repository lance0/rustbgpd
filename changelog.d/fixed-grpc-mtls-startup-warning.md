### Fixed

- Count mTLS as authentication and transport encryption when selecting the
  non-loopback gRPC TCP startup warning and startup summary label (`(mTLS)` /
  `(mTLS + token auth)`), so mTLS listeners no longer log "without
  authentication" or "no transport encryption".
- Allow `BGP_EVENT_TYPE_STREAM_LAGGED` with `EVENT_CATEGORY_POLICY` in
  `EventService.WatchEvents` and `rbgp events watch` filter validation to match
  the in-band lag signals emitted by policy and dataplane-summary streams.
