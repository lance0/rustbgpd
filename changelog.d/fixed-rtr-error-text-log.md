### Fixed

- `RtrClient` now escapes RTR Error Report text to printable ASCII and bounds
  each logged value to 512 bytes with a `...` cut marker, so a cache cannot
  split daemon log records or inject terminal escapes. The public
  `RtrError::ServerError.text` value remains unchanged for library callers.
