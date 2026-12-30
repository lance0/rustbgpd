### Fixed

- Reject the unspecified IPv6 address `::` as a neighbor address at startup,
  on reload, in config transactions and in `AddNeighbor`, just as for `0.0.0.0`.
