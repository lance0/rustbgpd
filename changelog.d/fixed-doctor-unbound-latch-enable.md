### Fixed

- `rbgp doctor` and the interface-only latch documentation now say that
  `rbgp neighbor <if> enable` clears the latch only after a peer address is
  bound on the link. The daemon refuses enable for an unbound neighbor.
