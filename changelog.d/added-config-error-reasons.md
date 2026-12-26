### Added

- Errors that `ConfigService` returns for a config transaction carry a
  machine-readable `google.rpc.ErrorInfo` reason. Clients can distinguish a
  stale plan, a request to correct, another pending transaction, a transaction
  that is no longer pending and an unknown outcome. A request refused before it
  reaches the service, for example for its role, has no reason.
  Invalidated paged walks return `WALK_INVALIDATED`. See the
  [API reference](../docs/reference/api.md).
