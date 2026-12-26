### Fixed

- After a planned restart, a client could keep VPN routes of a route target
  that it had given up while the VPN family still waited. This needed a client
  with IPv4 and IPv6 unicast in a shared update group for which there was no
  space left to record what it had been sent. The routes stayed until the
  client's session was reset. The daemon now remembers these withdrawals and
  sends them when the wait ends. See the
  [known issues](../docs/reference/known-issues.md).
