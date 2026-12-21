### Fixed

- When a peer reconnects during graceful restart with a different reflector
  client role, non-clients now receive retained unicast and VPN routes according
  to the new role. Previously, a non-client joining an existing update group
  could receive a route that should be suppressed or miss an eligible route.
