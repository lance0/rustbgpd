### Fixed

- `BatchListPathExportDispositions` no longer rejects the whole batch when one
  requested unicast route key is malformed. A malformed key keeps its position
  as one entry with `found = false`, no rows and a per-key `error`
  (`invalid_key`, with a `keys[i]:` message), matching the FlowSpec batch
  contract. Parsed duplicate keys and request-level errors still return
  `INVALID_ARGUMENT`.
