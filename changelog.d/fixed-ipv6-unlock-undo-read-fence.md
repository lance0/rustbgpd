### Fixed

- Undoing an IPv6 next-hop removal after an ambiguous failure or a failed restore now keeps operator reads blocked while waiting on the RIB between neighbors, while continuing to answer health checks.
