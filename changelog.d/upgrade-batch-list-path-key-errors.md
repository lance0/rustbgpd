### Upgrade notes

- A `BatchListPathExportDispositions` request that used to return
  `INVALID_ARGUMENT` for one malformed key now returns `OK` with that key at
  its position in `routes`, `found = false`, and `error.code = invalid_key`
  (`error.message` starts with `keys[i]:`). Request-level errors (empty or
  oversized key list, parsed duplicate keys, bad page token) still return
  `INVALID_ARGUMENT`. Clients that treated any call error as a batch-wide
  failure must read per-key `error` fields. See
  [batch read-back](../docs/reference/api.md#batch-read-back).
