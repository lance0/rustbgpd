### Fixed

- After a planned restart, clients that connect while the held routes are
  going out get the rest of their table right after that, about 10 ms apart.
  Before, only one of them was served per second, so the last of 32 clients
  waited 32 seconds. A large table now goes out in pages and without the
  routes that the client already has, so it no longer takes one long step of
  the daemon per client. Clients whose policy change had to pause, and a route
  refresh that waits for End-of-RIB in any address family, no longer wait for
  a one-second timer. See
  [RIB lifecycle](../docs/reference/rib-lifecycle.md).
