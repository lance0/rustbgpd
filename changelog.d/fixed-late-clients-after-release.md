### Fixed

- After a planned restart, clients that connect while the held routes are
  going out get the rest of their table and End-of-RIB soon after that.
  Before, only one of them was served per second: with 32 such clients, the
  last one had to wait 34 seconds. In 11 runs on a busy machine it now had its
  table 0.6 to 2.4 seconds after the held routes were sent. A large table now
  goes out in pages and without the routes that the client already has, so it
  no longer takes one long step of the daemon per client. A client that reads
  too slowly can still wait up to one second longer. Clients whose policy
  change had to pause, and a route refresh that waits for End-of-RIB in any
  address family, no longer wait for a one-second timer. See [RIB
  lifecycle](../docs/reference/rib-lifecycle.md).
