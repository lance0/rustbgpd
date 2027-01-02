### Added

- [`[[networks]]`](../docs/reference/configuration.md#networks) originates
  global IPv4/IPv6 prefixes without a kernel route check. They beat received
  routes and return before End-of-RIB. Reload or transact without session
  resets. `rbgp rib` shows `config` (`"configured": true` in JSON).
