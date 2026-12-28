### Fixed

- After a planned restart, a resend could wait until the end of the
  [restart window](../docs/reference/configuration.md#planned-restart-window)
  (affected: v0.84.0 to v0.90.4). This applied to `refresh-out`, a graceful
  shutdown toggle and an ORF request if a session collision let rustbgpd send
  a family before the wait for the neighbor was over. The resend now runs once
  that family is sent. Clients with their own table, such as those with
  Add-Path send or ORR, could miss the family's routes for the same time.
- After a planned restart, a dataset change in one address family could hold
  back another family's table or withdrawals until the end of the restart
  window (affected: v0.84.0 to v0.90.4). This could happen to a client with its
  own table if a returning neighbor made the first family wait again.
- If a returning neighbor starts the wait for End-of-RIB again, the clients of
  an update group now share one read of its table. Before, the RIB read it once
  per client and did nothing else meanwhile. A client still needs its own read
  if it has an outbound prefix maximum, VPN routes, routes that could not be
  sent to it, or its own best path under a BGP Role that can withhold routes.
- A dataset refresh during the wait for End-of-RIB no longer makes later policy
  reloads read the whole table once per client. During the wait itself, a
  reload can still do so if a policy reads a dataset and one of the clients'
  families is held.
