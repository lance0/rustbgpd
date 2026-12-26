### Added

- Config transaction errors carry a machine-readable `google.rpc.ErrorInfo`
  reason. Clients can distinguish a stale plan from a wrong confirmation ID
  or a transaction that is no longer pending. Invalidated paged walks return
  `WALK_INVALIDATED`. See the [API reference](../docs/reference/api.md).
