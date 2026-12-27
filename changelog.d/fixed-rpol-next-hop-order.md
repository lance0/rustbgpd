### Fixed

- On IPv6 unicast routes, a later IPv4 `set next-hop` in the same
  `.rpol` term no longer cancels an earlier IPv6 next hop or `self`.
