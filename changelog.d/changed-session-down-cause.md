### Changed

- The `session down` log line has a new field `cause` with the words of the
  session event, such as `closed without NOTIFICATION`. `Last Error` and
  `last_error` now record that close too, instead of keeping an older error;
  a close before Established leaves the NOTIFICATION of an earlier try. [Flap
  triage](../docs/cookbook/peer-flap-triage.md).
