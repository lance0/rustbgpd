### Changed

- `session down` adds the event `cause`, e.g. `closed without NOTIFICATION`.
  `Last Error` and `last_error` record that close unless it precedes
  Established, preserving an earlier NOTIFICATION. [Flap
  triage](../docs/cookbook/peer-flap-triage.md).
