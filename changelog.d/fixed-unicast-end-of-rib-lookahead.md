### Fixed

- During a mass reconnect, a small unicast UPDATE no longer waits behind
  unrelated IPv4 or IPv6 unicast End-of-RIB messages or a queue of more
  than 64 peers with retained routes. Updates to prefixes that a restart
  can remove still wait for the stale routes to clear.
