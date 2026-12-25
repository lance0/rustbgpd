### Fixed

- After a planned restart, a client could keep a withdrawn route until its
  session reset. It happened if an injected blackhole that the client may not
  get replaced the route during the wait for End-of-RIB, and the RIB had no
  space to record what it had sent to the client. The withdrawal now goes out
  when the wait ends. See
  [known issues](../docs/reference/known-issues.md#resolved).
