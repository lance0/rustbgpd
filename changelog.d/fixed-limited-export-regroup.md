### Fixed

- Batched export-policy changes and restores apply each limited client's
  outbound admission rules during regroup. Each paced command moves at most
  one limited client. Eligible unlimited movers keep sharing their update.
  See the [reload matrix](../docs/reference/reload-matrix.md) for the daemon-wide
  delays possible during a full-table resync, cold build or final cleanup.
  In a test with 32 clients, eight movers and 12,288 routes, a cold move took
  149 ms versus 140 ms on the previous code. On warm restore, settled daemon
  memory was 119 MiB versus 105 MiB in that confirmation run. Across 12
  repeated restores in a separate diagnostic, both versions returned to the
  same live group rows and admitted route keys after every restore.
