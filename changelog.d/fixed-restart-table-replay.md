### Fixed

- After a planned restart, a client still receiving its first IPv6 routes
  could receive the entire IPv4 table twice when the IPv4 startup hold
  ended. The same could happen with the families reversed. The initial
  replay now sends the released routes without a second copy at release.
