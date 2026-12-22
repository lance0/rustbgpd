### Fixed

- A route-server client with `rs_control_communities` could keep withdrawn
  routes after a forced outbound refresh. It took a client too slow to accept
  a withdrawal, a control community hiding the prefix's new best path from
  that client, and a graceful-shutdown toggle or
  `rbgp neighbor <addr> refresh-out` before the withdrawal was retried. The
  refresh now sends the missed withdrawals too. v0.60.0 and later are
  affected.
