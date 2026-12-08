### Fixed

- The injection API now refuses inputs it used to accept but could not
  advertise as sent. `AddFlowSpec`, `AddLeasedFlowSpec` and
  `AddGuardedFlowSpec` return `INVALID_ARGUMENT` for a negative or NaN
  `traffic_rate` or `traffic_rate_packets` (previously encoded as 0, which
  discards all matching traffic), for a typed action type other than the
  VRF `redirect` given more than once, and for a component value wider
  than its field (for example `ip_protocol` above 255, a port above 65535,
  DSCP above 63, or an IPv4 fragment value with bits outside `0x0f`). `AddPath` and `AddLeasedPath`
  refuse AS 0 in `as_path` (RFC 7607), and `AddPath`, `AddFlowSpec` and
  `AddEvpnRoute` refuse path attributes that cannot fit in one UPDATE of
  65535 octets. Such routes were previously stored but never advertised.
  **Operator-visible:** a client that sent any of these inputs now gets an
  error instead of a stored rule or route. A rate of 0 remains an explicit
  discard. See the [API reference](../docs/reference/api.md).
