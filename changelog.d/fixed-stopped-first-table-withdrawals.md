### Fixed

- After a planned restart, a client no longer keeps a route that was withdrawn
  while its first table was still going out. This could happen in v0.90.0 only,
  to a client with both IPv4 and IPv6: the RIB had no space left to record what
  it had sent, and the other address family began to wait for End-of-RIB again
  before the client's resync. The RIB then forgot which routes the client still
  had to lose, and they stayed until the session reset. It now sends those
  withdrawals first, or keeps them for the end of the wait. See
  [known issues](../docs/reference/known-issues.md#resolved).
