### Changed

- With at least 10,000 unicast prefixes, a unicast UPDATE of up to 16
  rows can pass other peers' queued unicast ROUTE-REFRESH requests. One
  answer or group of answers gets a turn before another UPDATE can pass.
  The [queue ordering rules](../docs/reference/rib-lifecycle.md) list the
  settings that keep arrival order, including any outbound prefix limit.
