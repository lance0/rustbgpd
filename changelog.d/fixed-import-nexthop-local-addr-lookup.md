### Fixed

- Import next-hop resolution now looks up the local TCP socket address only
  when an import policy applies `next-hop self`, and reuses that lookup across
  the routes in the same UPDATE instead of calling `getsockname` for every
  accepted route.
