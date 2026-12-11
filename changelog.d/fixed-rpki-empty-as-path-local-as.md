### Fixed

- RPKI route-origin validation (RFC 6811 §2) now validates routes with an
  absent or empty `AS_PATH` (such as iBGP-originated, route-reflector client,
  and locally injected prefixes) against the speaker's own local ASN instead of
  always returning `NotFound`, while keeping `AS_SET`-final paths at origin
  `NONE` (`Invalid` when covered by any VRP, `NotFound` otherwise). Policy
  `route.origin-as` (`RouteContext.origin_asn`) remains unchanged (`None` for
  absent or empty paths).
