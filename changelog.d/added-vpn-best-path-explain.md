### Added

- `rbgp rib --prefix P --rd RD --explain` and `ExplainBestPath` with `rd`
  show VPNv4/VPNv6 selection (`route_distinguisher` in JSON), not RTC export
  filtering. VPN skips configured-network, RPKI and ASPA ranking. During
  restart deferral expect the frozen winner or `NOT_FOUND`.
