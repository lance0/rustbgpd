### Documentation

- During RFC 4724 selection deferral, a new RTBH route can wait for the
  release before it reaches a peer in update-group recovery fallback with a
  `peer_limit`, `daemon_limit` or `allocation_failure` cause, when the route
  is a non-host prefix or the peer also receives a host route from another
  neighbor in that family. The route arrives late, never wrong. `rbgp doctor`
  now names this case on the peer's `outbound_resync` check, and
  [operations](../docs/reference/operations.md#update-group-recovery-fallback)
  and [known issues](../docs/reference/known-issues.md) document it.
