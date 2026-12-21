### Fixed

- A specific IPv6 export `set_next_hop` rewrite now drops the received
  link-local companion and its interface scope instead of advertising the
  previous router's link-local address alongside the new global next hop.
