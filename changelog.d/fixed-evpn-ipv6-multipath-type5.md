### Fixed

- An IPv6 Type 5 route with two or more paths (all-active Ethernet segment) is
  now removed from the kernel when it is withdrawn. The daemon did not
  recognize its own route after the next read: it reported the route as
  replaced by another program, no longer changed or removed it, and did not
  take it over after a restart. IPv4 routes and routes with one path were not
  affected. Releases v0.51.0 to v0.87.0 have this bug. In v0.41.0 to v0.50.0,
  only the takeover after a restart was missing.
