### Fixed

- Runtime `AddNeighbor` refuses with `FAILED_PRECONDITION` when a
  `[[dynamic_neighbors]]` range whose peer group applies `md5_password` or
  `ttl_security` covers the address. Previously the neighbor was accepted and
  persisted: with MD5 the next SIGHUP or restart rejected the file, and with
  GTSM the range's TTL floor silently applied until the next reload. Add the
  neighbor through the config file and SIGHUP instead.
