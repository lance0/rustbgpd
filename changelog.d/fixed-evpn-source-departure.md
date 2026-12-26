### Fixed

- A neighbor with many EVPN routes that leaves no longer stops the RIB until
  every client has every withdrawal. Selecting, sending and freeing its routes
  was one step that grew with the routes and the clients: about 3 s for 100,000
  routes and 32 clients. The routes now leave in pages of at most 256, also when
  the restart timer of a neighbor ends that did not come back, and EVPN and VPN
  updates of other neighbors are served between two pages. Ethernet A-D,
  inclusive multicast and Ethernet segment routes are withdrawn first. See
  [Session ends](../docs/reference/rib-lifecycle.md#session-ends).
  **Operator-visible:** these departures no longer add to
  `bgp_rib_paced_fallback_total{job="source_departure",cause="ineligible_shape"}`.
  A departure whose EVPN routes fit into one page now counts
  `cause="small_departure"`. Labeled, FlowSpec and RT-Constrain routes of the
  neighbor leave in the first step. If it has more than 1,024 of them, or any
  BGP-LS routes, everything still leaves in one step.
