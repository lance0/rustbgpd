### Changed

- After a crash or [prepared
  restart](../docs/reference/configuration.md#prepared-restart) on the same
  boot, `rbgp rib fib` shows matching routes as `installed/restart_hold` until
  the table accepts a path or the [wait
  ends](../docs/reference/configuration.md#start-after-a-crash). A later
  withdrawal takes effect even during replay. Dynamic ranges can keep
  unanswered prefixes waiting until the deadline. Current paths take priority
  under `max_routes`. Routes that could not be withdrawn get no second wait
  after a crash.
- A prepared stop can keep routes across offline table edits. An ordinary stop
  allows up to 90 seconds for cleanup. Check both families afterward.
