### Fixed

- After a planned restart, clients that had a few routes before the first
  address family was released, such as one route from a neighbor that the
  daemon does not wait for or one injected blackhole, now share the record of
  sent routes too. Before, one such route was enough for each client to note
  all released routes itself, 32 bytes each. With 100 clients and a million
  routes, that passed the 512 MiB limit for the daemon. The daemon then built
  whole tables for clients again. If a shared export policy had also changed
  before the release, clients missed most IPv4 routes until IPv6 was released
  too, or the other way around. This still holds for clients with more than
  1,024 routes before the release.
