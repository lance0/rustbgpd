### Fixed

- Starting route retention on a live session that negotiated no IPv4 or
  IPv6 unicast no longer makes later RPKI changes request unrelated tables.
  The daemon still requests ordinary FlowSpec routes after a VRP change.
