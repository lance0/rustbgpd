### Added

- Match the next hop or peer against a prefix-set in `.rpol` with
  `route.next-hop in NAME` or `peer.address in NAME`. The address is a
  /32 or /128. A missing address does not match. Reading the peer address
  in an export policy disables update-group sharing for that peer.
