### Fixed

- Injection and `WatchEvents` callers can now distinguish the exhausted
  resource without parsing error messages. `RESOURCE_EXHAUSTED` includes an
  [error reason](../docs/reference/api.md#error-taxonomy) and the numeric
  limit for owners, keys, mutation windows, or event streams.
