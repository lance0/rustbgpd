### Fixed

- A client that connects while the daemon holds routes back after a restart
  no longer waits for the release to get a new blackhole host route in one
  case: it had fallen behind, the RIB had no room for its sent-route record,
  and it had missed the withdrawal of another injected route. The RIB now
  counts the client's routes when it refuses the record, as it already does
  for clients that connected before the hold. The route was late, not lost.
