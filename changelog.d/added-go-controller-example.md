### Added

- The [Go API examples](../examples/api-go/README.md) now include a controller
  that adds a leased blackhole route and a guarded FlowSpec rule, renews from
  `lease_remaining_ms`, reads back after a lost reply, replays one pass at a
  time after a restart, and removes its entries on Ctrl-C.
