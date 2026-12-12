### Added

- `FlowSpecRouteEntry`, `ReceivedFlowSpecRouteEntry`, and `EvpnRouteEntry` now
  carry additive `stale` (RFC 4724 Graceful Restart) and `llgr_stale` (RFC 9494
  Long-Lived Graceful Restart) flags across selected, received, advertised,
  `ExplainEvpnRoute`, and EVPN route-event views, matching unicast, VPN,
  labeled-unicast, and RT-Constrain entries. `rbgp flowspec`, `rbgp evpn`, and
  `rbgp events` render `S`/`L` markers in human output and emit `"stale": true`
  / `"llgr_stale": true` in JSON when set
  ([API reference](../docs/reference/api.md#flowspec-routes)).
