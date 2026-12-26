### Changed

- Paged private unicast initial tables (`>= 10,000` routes) now cover
  RFC 9107 Optimal Route Reflection (ORR) clients without Add-Path send
  and dual-stack Add-Path or ORR clients joining while one unicast family
  is live and the other is still held under a restart selection deferral.
  Each page also ends at the next prefix boundary once candidate paths
  gathered reach the shared 16,384-candidate page budget. See
  [RIB lifecycle](../docs/reference/rib-lifecycle.md#session-comes-up).
