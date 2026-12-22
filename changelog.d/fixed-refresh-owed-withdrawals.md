### Fixed

- A route-server client with `rs_control_communities` could keep withdrawn
  routes after a forced outbound refresh. It took another neighbor's session
  going down while the client was too slow to accept the withdrawals, a
  control community hiding the replacement paths from that client, and a
  graceful-shutdown toggle or `rbgp neighbor <addr> refresh-out` before the
  withdrawals were retried. Under memory pressure on recovery records, any
  missed withdrawal could be affected. The refresh now sends the missed
  withdrawals too. v0.60.0 and later are affected.
