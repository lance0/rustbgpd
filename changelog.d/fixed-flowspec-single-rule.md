### Fixed

- Single-rule FlowSpec changes no longer recount the peer's entire table for
  prefix gauges. With RFC 9117 validation enabled, the daemon looks up the
  changed rule in each peer's table instead of reading every rule.
