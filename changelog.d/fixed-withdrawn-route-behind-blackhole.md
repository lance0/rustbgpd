### Fixed

- After a planned restart, a client could keep a route until its session reset
  although it should have been withdrawn. It happened if a dataset change
  denied the route during the wait for End-of-RIB, or if an injected blackhole
  that the client may not get replaced it, and the RIB had no space to record
  what it had sent to the client. The withdrawal now goes out when the wait
  ends. See [known issues](../docs/reference/known-issues.md#resolved).
