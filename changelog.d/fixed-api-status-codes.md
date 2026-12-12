### Fixed

- `SetPolicy` for a name owned by an `.rpol` file returns
  `FAILED_PRECONDITION` instead of `INTERNAL`, so a client does not retry a
  refusal that changed nothing.
- Runtime `AddDynamicNeighbor` / `DeleteDynamicNeighbor` on a range pinned by
  an MD5 key, TTL security, TCP MSS or TCP-AO, on a peer group that enables
  BFD, or on a range that runs BFD, returns `FAILED_PRECONDITION` instead of
  `INVALID_ARGUMENT`. Malformed prefixes, host addresses and bad limits still
  return `INVALID_ARGUMENT`.
- `ApplyEvpnRuntime` reports a binding-only or `[evpn_core_isolation]`-only
  change as `COMMITTED` with the EVPN model generation unchanged, and sets the
  new `plan.bindings_changed` field; its dry run keeps the shape or step
  message and appends what would be updated.
