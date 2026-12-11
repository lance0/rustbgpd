### Fixed

- Runtime `AddNeighbor` refuses with `FAILED_PRECONDITION` when a
  `[[dynamic_neighbors]]` range whose peer group applies `md5_password` or
  `ttl_security` covers the address. With MD5 the failure changes from
  `INVALID_ARGUMENT` (a config-shape rejection) to `FAILED_PRECONDITION`
  (restart required) with a message naming the covering range; with GTSM the
  add changes from accepted, silently inheriting the range's TTL floor until
  the next reload, to refused. Add the neighbor through the config file and
  SIGHUP instead.
