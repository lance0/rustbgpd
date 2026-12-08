### Upgrade notes

- On an IPv6-transport session that does not negotiate Extended Next Hop,
  IPv4 routes that need next-hop self are now withheld instead of being sent
  with the router ID as `NEXT_HOP`. A setup that relied on a routed router ID
  worked by accident; set the next hop with an export policy `set_next_hop`
  for that neighbor, or peer over IPv4 transport. Watch
  `bgp_exact_export_rejections_total{reason="missing_ipv4_next_hop"}` after
  the upgrade.
