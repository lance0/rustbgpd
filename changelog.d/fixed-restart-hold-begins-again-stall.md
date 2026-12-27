### Fixed

- After a planned restart, a restarting neighbor that comes back while others
  are already served can start the wait for End-of-RIB again. The RIB then
  read the table of an update group once for each client of that group, in one
  step in which nothing else ran. The clients of a group now share that
  read. Clients with an outbound prefix limit, VPN routes, routes that could
  not be sent to them, or their own best path under a BGP Role that withholds
  routes are still read one by one.
