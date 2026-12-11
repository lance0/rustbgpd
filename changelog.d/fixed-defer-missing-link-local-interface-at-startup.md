### Fixed

- Static IPv6 link-local neighbors whose configured `interface` does not exist
  yet at daemon startup are now deferred with a warning instead of exiting the
  daemon, allowing numbered and resolvable peers to come up while the deferred
  peer retries and follows the interface by name once it appears (preserving
  opt-in Capability 77, rebuilding next-hop scope and the export encoder
  profile on activation, and surviving hot updates while absent). Link-local
  neighbors with BFD enabled still require their interface at startup, and
  SIGHUP / `AddNeighbor` continue to require a resolvable interface for new or
  replaced sessions
  ([scoped neighbor identity](../docs/reference/configuration.md#scoped-neighbor-identity)).
