### Fixed

- With long-lived graceful restart (LLGR), a neighbor could drop twice before
  End-of-RIB and come back without a route that only the session in between had
  sent. When the long-lived time of that family ended while the neighbor was
  sending its routes again, the route stayed in use until End-of-RIB or
  `gr_stale_routes_time`. It is now removed when the long-lived time ends, as
  RFC 9494 section 4.2 requires. A large IPv4 or IPv6 unicast table is cleaned
  up in batches.
