### Fixed

- A route-server client with `rs_control_communities` could keep withdrawn
  routes after a forced outbound refresh. It took another neighbor's session
  going down while the client was too slow to accept the withdrawals, a control
  community hiding the replacement paths from that client, and a
  graceful-shutdown toggle or `rbgp neighbor <addr> refresh-out` before the
  withdrawals were retried. When memory for recovery records ran short, an
  ordinary withdrawal or a changed control community could take the place of
  the lost session. The refresh now sends the missed withdrawals too. v0.60.0
  and later are affected.
