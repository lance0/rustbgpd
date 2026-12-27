### Fixed

- A client in an update group that gets its first table in pages (from 10,000
  routes) now counts as a pending outbound resync when a dataset update arrives
  meanwhile. Before, `rbgp config last-reload` could report `converged` and
  `rbgp neighbor` no pending resync while the client still held routes that the
  updated dataset denies. The routes were withdrawn later in the same table.
