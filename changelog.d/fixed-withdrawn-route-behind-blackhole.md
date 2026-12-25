### Fixed

- After a planned restart, a client could keep a route until its session reset
  although it should have been withdrawn. It happened if a dataset change
  denied the route during the wait for End-of-RIB, or if an injected blackhole
  that the client may not get replaced it. It also needed a client in a shared
  update group with both IPv4 and IPv6, and a RIB that had no space to record
  what it had sent to that client. The withdrawal now goes out when the wait
  ends. See [known issues](../docs/reference/known-issues.md#resolved).
