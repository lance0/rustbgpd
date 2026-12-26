### Fixed

- An IPv4 or IPv6 unicast route that a client could not be sent, for example
  because its UPDATE is too long, no longer counts as refused after export
  policy, a community, the client's own prefix filter (ORF) or its BGP role has
  stopped it. Clients with Add-Path or a table of their own always kept the
  mark. Clients that share a table kept it when a restart still held back their
  other address family, when a community stopped the route while the client was
  behind, or when the route was withdrawn before the client's first table
  reached it.
  **Operator-visible:** if the route is permitted again and still cannot be
  sent, `bgp_exact_export_rejections_total` counts it again. Policy reloads for
  a client whose refused routes are all stopped no longer add
  `bgp_rib_paced_fallback_total{cause="ineligible_shape"}`. A client that fell
  behind can get more withdrawals of routes it never had, which BGP ignores.
