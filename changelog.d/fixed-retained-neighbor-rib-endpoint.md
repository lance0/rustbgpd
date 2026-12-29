### Fixed

- `ListNeighbors` and `GetNeighborState` now render a retained neighbor row
  with the address and interface captured with its RIB summary, even when the
  neighbor rebinds or its released identity is reused before the reply is
  built. Before, a retention-only row could show the new endpoint or an
  unresolved identity, and a folded row could take another neighbor's place.
  Peer-scoped known-peer checks for retained neighbors use the same captured
  identity.
