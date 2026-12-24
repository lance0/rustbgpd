### Fixed

- A route-server client with `rs_control_communities` could keep withdrawn
  routes after a forced outbound refresh or a move between update groups. It
  took all of this:
  - another neighbor's session went down while the client was too slow to accept
    the withdrawals;
  - a control community hid the replacement paths from that client;
  - before the withdrawals were retried, a graceful-shutdown toggle or
    `rbgp neighbor <addr> refresh-out` refreshed the client, or it changed
    groups through `slow_peer_isolation` or an export policy change that denied
    those prefixes.

  When memory for recovery records ran short, an ordinary withdrawal or a
  changed control community could take the place of the lost session. The refresh
  and the move now send the missed withdrawals too. v0.60.0 and later are
  affected.
