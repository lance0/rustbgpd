### Fixed

- Administrative shutdown commands in `OpenSent` and `OpenConfirm` now send a
  BGP Cease/Administrative Shutdown NOTIFICATION (6/2) before closing TCP
  instead of dropping the connection silently. Collision losers and secondary
  inbound candidates dropped during NOTIFICATION backoff, a BFD hold on an
  enabled peer, a timed-out primary state query, or a dynamic peer's primary
  going idle send Cease/Connection Collision Resolution (6/7) only when
  connected (and stay silent before OPEN), leaving operator disable, reset,
  delete, disabling latches, and daemon shutdown on Administrative Shutdown
  (6/2).
