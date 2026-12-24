### Fixed

- After a planned restart, a client still receiving its first IPv6 routes
  could receive the entire IPv4 table twice when the IPv4 startup hold
  ended. The same could happen with the families reversed. The release
  still sends the first rows. The initial replay skips the second copy
  when the released family started empty and its routes have not changed.
