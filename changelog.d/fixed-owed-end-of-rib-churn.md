### Fixed

- A receiver catching up on unicast, labeled unicast, VPN, EVPN or FlowSpec
  routes now gets End-of-RIB after its first table even if routes keep
  changing. Later changes follow as ordinary updates. Previously a Graceful
  Restart helper could wait for its stale-route timer to expire.
