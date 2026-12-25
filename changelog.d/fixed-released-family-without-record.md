### Fixed

- After a planned restart, a client in a shared update group with both IPv4
  and IPv6 now gets the family whose wait for End-of-RIB has ended, even if
  the RIB had no space to record what it had sent to the client. In v0.90.0
  and v0.89.1 such a client got no new routes, changes or withdrawals of that
  family until the other family was released too, up to `gr_restart_time`. The
  RIB also built the client's whole table again on every retry. It now sends
  the released family once, with withdrawals for everything else that the
  client may have, and then usually only changes. See
  [known issues](../docs/reference/known-issues.md#resolved).
