### Fixed

- Duplicate connections to an Established peer without negotiated Graceful
  Restart are dropped without waiting for the busy session to answer a state
  query. Peers that negotiated Graceful Restart can still reconnect before
  the old connection closes.
