### Fixed

- A neighbor with many VPNv4 or VPNv6 routes that leaves no longer stops the RIB
  in one step that grows with its routes: about 0.4 s for 100,000 routes and 32
  clients. The routes now leave in pages of about 1,024, as EVPN routes do (all paths of
  a prefix leave together), and updates of other neighbors are served between two
  pages. See
  [Session ends](../docs/reference/rib-lifecycle.md#session-ends).
  **Operator-visible:** these departures no longer add to
  `bgp_rib_paced_fallback_total{job="source_departure",cause="ineligible_shape"}`.
