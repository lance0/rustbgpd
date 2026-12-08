### Fixed

- The injection API now refuses inputs it used to accept but could not
  advertise as sent, with `INVALID_ARGUMENT` before any change.
  `AddFlowSpec`, `AddLeasedFlowSpec` and `AddGuardedFlowSpec` refuse a
  negative or NaN traffic rate, typed or raw (previously encoded as 0,
  which discards all matching traffic), a second `traffic_rate`,
  `traffic_rate_packets`, `traffic_action` or `traffic_marking`, and an
  identical action given twice; distinct `redirect` and `redirect_ip`
  values may still repeat. A FlowSpec component value wider than its field
  (for example `ip_protocol` above 255, a port above 65535, DSCP above 63,
  or an IPv4 fragment value with bits outside `0x0f`) is refused by those
  adds and also by `DeleteFlowSpec`, `DeleteGuardedFlowSpec` and
  `ListFlowSpecExportDispositions`, and gives an error entry in
  `BatchListFlowSpecExportDispositions`. `AddPath` and `AddLeasedPath`
  refuse AS 0 in `as_path` (RFC 7607). Every add RPC, leased and guarded
  forms included, and `AddEvpnRoute` refuse a route whose complete UPDATE
  exceeds 65535 octets, measured with 4-octet AS encoding and without
  Add-Path; such routes were previously stored but never advertised. A
  2-octet-AS or Add-Path peer, and what export adds per peer such as a
  prepended AS or LOCAL_PREF, remain per-peer export results. `rbgp flowspec add` now refuses a repeated `--action`
  of the same type other than `redirect`.
  **Operator-visible:** a client that sent any of these inputs now gets an
  error instead of a stored rule or route. A rate of 0 remains an explicit
  discard. See the [API reference](../docs/reference/api.md).
