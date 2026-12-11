### Fixed

- RPKI route-origin validation (RFC 6811 §2) now validates iBGP-learned and
  locally injected routes with an absent or empty `AS_PATH` (such as
  iBGP-originated, route-reflector client, and locally injected prefixes)
  against the speaker's own local ASN instead of always returning `NotFound`.
  Empty or absent `AS_PATH` routes received over eBGP (such as from an
  eBGP session exempt from the first-AS check) never map to the local ASN and
  instead validate with origin `NONE` (`Invalid` when covered by any VRP,
  `NotFound` otherwise). Policy `route.origin-as` (`RouteContext.origin_asn`)
  remains unchanged (`None` for absent or empty paths).
