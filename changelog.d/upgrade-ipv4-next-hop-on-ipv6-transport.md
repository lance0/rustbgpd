### Upgrade notes

- On an IPv6-transport session that does not negotiate Extended Next Hop,
  IPv4 routes that need next-hop self are now withheld instead of being sent
  with the router ID as `NEXT_HOP`. A setup that relied on a routed router ID
  worked by accident; set the next hop with an export policy `set_next_hop`
  for that neighbor, or peer over IPv4 transport. Watch
  `bgp_exact_export_rejections_total{reason="missing_ipv4_next_hop"}` after
  the upgrade. `rustbgpd --check --strict` now exits 1 for an eBGP neighbor
  on IPv6 transport that carries `ipv4_unicast`, which the default families
  include; to clear it, list the neighbor's `families` without
  `ipv4_unicast`, keep both unicast families so Extended Next Hop can be
  negotiated and accept the conditional warning under plain `--check`, or
  make it a route-server client.
