### Fixed

- EVPN routes and [`rbgp evpn explain`](../docs/reference/api.md#explain-an-exact-evpn-route)
  now name the interface of a link-local neighbor (`fe80::1%eth0`), so two
  neighbors with the same address can be told apart. The RPC reports it in the
  new fields `EvpnRouteEntry.peer_interface`,
  `ExplainEvpnExport.peer_interface`,
  `ExplainEvpnRouteResponse.received_from_interface` and
  `ExplainSrv6Argument.scope_peer_interface`. The MCP tool
  `rbgp_explain_evpn_route` shows it too.
