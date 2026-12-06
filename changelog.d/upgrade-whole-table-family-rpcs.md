### Upgrade notes

- Replace the removed whole-table family reads with their bounded
  pages: `ListVpnRoutes`, `ListLabeledRoutes`, `ListRtcRoutes` and
  `ListBgpLsRoutes` with `ListVpnRibRoutes`, `ListLabeledRibRoutes`,
  `ListRtcRibRoutes` and `ListBgpLsRibRoutes` with `view = BEST`;
  `ListEvpnRoutes` with `ListBestEvpnRoutes`; and `ListTopologyNodes` and
  `ListTopologyLinks` with `ListOrrTopologyNodes` and
  `ListOrrTopologyLinks`. Each old `peer_filter` becomes
  `source_peer_filter`, and the VPN and labeled string `afi_safi` becomes
  the typed `AddressFamily`. Follow `next_page_token` until it is empty. The
  removal waives the 90-day half of the deprecation notice and reverses its
  "no removal" note. Use `rbgp` v0.83.0 or later against this daemon:
  older binaries call the removed methods and get `UNIMPLEMENTED` for
  `rbgp evpn`, `rbgp rib vpn|labeled|rtc|bgpls` and `rbgp topology`. See the
  [upgrade note](../docs/how-to/deployment.md#bounded-family-reads).
