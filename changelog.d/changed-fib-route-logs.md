### Changed

- [Per-route logs](../docs/reference/operations.md#key-log-messages) move
  from INFO to DEBUG. BLACKHOLE and EVPN cleanup log INFO summaries.
  `changed general FIB routes` uses INFO except for small route events
  (DEBUG). Warnings group unusable saved routes and failed removals per pass;
  an unanswered removal ending cleanup gets a separate warning.
