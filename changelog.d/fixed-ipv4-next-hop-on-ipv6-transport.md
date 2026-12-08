### Fixed

- An IPv4 unicast route that needs the session's own IPv4 next hop (the eBGP
  rewrite, next-hop self, or an injected next-hop-self route) is no longer
  sent with the router ID as `NEXT_HOP` on an IPv6-transport session without
  Extended Next Hop, where the session has no local IPv4 address. The route
  is withheld from that peer, a copy already advertised is withdrawn, and the
  refusal is counted in
  `bgp_exact_export_rejections_total{reason="missing_ipv4_next_hop"}`, a new
  reason value. Routes with an export-policy IPv4 `set_next_hop`, and routes
  that keep a third-party IPv4 next hop (iBGP, route-server clients), are
  still sent. `rustbgpd --check` warns about eBGP neighbors on IPv6 transport
  that carry `ipv4_unicast`. See the
  [configuration reference](../docs/reference/configuration.md).
- With Extended Next Hop negotiated, next-hop self and injected
  next-hop-self IPv4 routes now use `local_ipv6_nexthop` when it is set, as
  the eBGP rewrite already did, instead of the session's socket address.
- Unrecognized optional attributes and the BGP-LS Attribute are now
  propagated with the four low flag bits cleared, as RFC 4271 §4.3 requires,
  even when the upstream set them.
