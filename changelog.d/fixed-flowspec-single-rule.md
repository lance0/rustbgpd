### Fixed

- Single-rule FlowSpec changes no longer recount the peer's entire table for
  prefix gauges. With RFC 9117 validation enabled, the daemon looks up just
  that rule in each peer's table. Updates that change several rules still
  read every rule.
