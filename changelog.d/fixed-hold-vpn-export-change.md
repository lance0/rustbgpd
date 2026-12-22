### Fixed

- After a planned restart, VPN clients that share an update group could keep
  routes that they should no longer have, or miss routes that they should
  have. This happened if a policy dataset was refreshed, or a route reflector
  source reconnected with a different client role, while rustbgpd was holding
  VPN route selection for restarting neighbors, and the client already had its
  routes before the hold began. The end of the hold now applies the change.
