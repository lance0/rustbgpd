### Fixed

- A VPN or labeled-unicast route that a client could not be sent, for example
  because its UPDATE is too long, no longer counts as refused after export
  policy, suppression or RT-Constrain has stopped it.
  **Operator-visible:** if the route is permitted again and still cannot be
  sent, `bgp_exact_export_rejections_total` counts it again. Policy reloads for
  a client whose refused routes are all stopped no longer add
  `bgp_rib_paced_fallback_total{cause="ineligible_shape"}`. A client that fell
  behind can get more withdrawals of routes it never had, which BGP ignores.
