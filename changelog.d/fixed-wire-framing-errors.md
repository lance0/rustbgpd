### Fixed

- `rustbgpd-wire` now reports the enclosing OPEN parameter's byte offset
  for malformed capabilities and counts only available bytes on truncation.
  Invalid message lengths no longer report a fixed 4,096-byte ceiling on
  sessions that allow extended messages.
