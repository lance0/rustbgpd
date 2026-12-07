### Documentation

- During RFC 4724 selection deferral in an IPv4 or IPv6 unicast family, a
  new RTBH route can wait for the release before it reaches a peer in
  update-group recovery fallback with a `peer_limit`, `daemon_limit` or
  `allocation_failure` cause, after this daemon has advertised that peer
  routes learned from other neighbors in the family: a non-host RTBH route
  waits, and so does a host RTBH route when one of those routes is a host
  route. The route arrives late, never wrong. `rbgp doctor` now names this
  case on the peer's `outbound_resync` check when the deferred family is one
  the peer negotiated, and
  [operations](../docs/reference/operations.md#update-group-recovery-fallback)
  and [known issues](../docs/reference/known-issues.md) document it.
