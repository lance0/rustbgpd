### Fixed

- Policy checks now count the extra IPv6 test when a conditional
  `set next-hop` for IPv4 follows a next hop usable for IPv6. Policies
  that exceed the existing size or evaluation limit now fail to compile.
