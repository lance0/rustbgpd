### Fixed

- Logs from `RtrClient` now escape RTR Error Report text to printable ASCII
  and cut it to 512 bytes, marked with `...`, so a cache cannot split daemon
  log records or inject terminal escapes. The public
  `RtrError::ServerError.text` value remains unchanged for library callers.
