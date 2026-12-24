### Fixed

- After a planned restart, a client still receiving its first IPv6 routes
  could receive the entire IPv4 table twice when the IPv4 startup hold
  ended, and the IPv6 routes that it already had. The same could happen
  with the families reversed. The release still sends the first rows. The
  initial replay then sends the rows that the client lacks and the ones
  that changed. A client whose queue is full while more than about 5,000
  routes change can still receive the table twice, as can one whose
  replay cannot keep up with the changes.
