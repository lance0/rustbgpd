### Fixed

- When a peer reconnects during graceful restart with a different reflector
  client role, the reflector applies the new role to retained routes in every
  family. Existing and newly joined non-clients could previously receive a
  route that should be suppressed or miss an eligible route.
