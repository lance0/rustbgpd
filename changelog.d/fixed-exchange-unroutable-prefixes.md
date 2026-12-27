### Fixed

- Servers rendered from IXP Manager data now reject every prefix that IXP
  Manager's own BIRD filters reject. IPv4 prefixes shorter than /8 (for
  example `12.0.0.0/7` and `128.0.0.0/1`) and some IPv6 ranges (`200::/7`,
  `64:ff9b::/48`, the former 6bone and site-local space, and 6to4 prefixes with
  private IPv4 addresses) were passed on to the other members when they came
  from a member without registry filtering. A member with registry filtering
  could announce one only if it was registered or RPKI-valid. The looking glass
  shows these routes with IXP Manager's reason 3, `BOGON`.
- Servers rendered from ARouteServer data now reject IPv6 prefixes outside
  `2000::/3`, as ARouteServer's own filters do. Until now this depended on the
  site's bogon list; ARouteServer's default list has nearly all of them.
- The [route-server example](../examples/route-server/README.md) and its
  cookbook pages now also reject prefixes shorter than /8 (IPv4) or /16 (IPv6),
  multicast, IPv6 outside `2000::/3`, 6to4 more-specifics and the former 6bone.
  The migration page's member blocks no longer replace the global import chain;
  in that form they skipped the special-purpose and length filters.
  **Operator-visible:** a copied example doesn't change by itself; the upgrade
  notes say what to add.
