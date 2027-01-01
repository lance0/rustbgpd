### Added

- RPKI caches accept `host:port` as well as numeric addresses. The daemon
  resolves names on each connection attempt. `rbgp rpki caches` and
  `ListCaches` report a host-name cache's last failed attempt in `last_error`;
  a later successful connection clears it. TCP-MD5 and TCP-AO still require
  numeric addresses. Metrics and the cache inventory show the configured
  name and port. When the address changes, the daemon asks for a full
  table. A fallback to RTR v1 on the old address does not prevent trying
  v2 on the new one.
