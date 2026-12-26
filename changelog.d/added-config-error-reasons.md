### Added

- Config transaction errors carry a machine-readable `google.rpc.ErrorInfo`
  reason. Clients can distinguish a stale plan, a request to correct, another
  pending transaction, a transaction that is no longer pending and an unknown
  outcome. Invalidated paged walks return `WALK_INVALIDATED`. See the
  [API reference](../docs/reference/api.md).
