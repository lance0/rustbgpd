### Added

- RPKI caches accept `host:port` as well as numeric addresses. The daemon
  resolves names on each connection attempt. `rbgp rpki caches` and
  `ListCaches` report the last failed attempt in `last_error`. TCP-MD5 and
  TCP-AO still require numeric addresses. Metrics and the cache inventory
  show a host name and port as configured.
