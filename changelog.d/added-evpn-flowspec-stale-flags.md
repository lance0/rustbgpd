### Added

- `FlowSpecRouteEntry` and `EvpnRouteEntry` now report `stale: true` while
  retained during a source peer's RFC 4724 Graceful Restart window and
  `llgr_stale: true` during RFC 9494 Long-Lived Graceful Restart across
  selected, received (under `route`), advertised, `ExplainEvpnRoute`, and EVPN
  route-event views. `rbgp flowspec`, `rbgp evpn`, and `rbgp events` show `S`
  (GR stale) and `L` (LLGR stale) markers in human output and include `"stale":
  true` or `"llgr_stale": true` in JSON when set
  ([API reference](../docs/reference/api.md#list-flowspec-routes)).
