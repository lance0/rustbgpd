### Fixed

- Administrative shutdown commands in `OpenSent` and `OpenConfirm` now send a
  BGP Cease/Administrative Shutdown NOTIFICATION (6/2) before closing TCP
  instead of dropping the connection silently. Collision losers and secondary
  inbound candidates retired for NOTIFICATION backoff or BFD hold send
  Cease/Connection Collision Resolution (6/7) only when connected (and stay
  silent before OPEN), never Administrative Shutdown (6/2).
