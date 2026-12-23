### Fixed

- `RtrClient` now escapes RTR Error Report text to printable ASCII and cuts
  it to 512 bytes in the log, marked with `...`, so a cache cannot
  split daemon log records or inject terminal escapes. The public
  `RtrError::ServerError.text` value remains unchanged for library callers.
