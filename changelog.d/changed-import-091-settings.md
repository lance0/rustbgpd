### Changed

- [`rbgp config import`](../docs/cookbook/route-server-migration.md#imported-setting-coverage)
  translates BFD and BMP of FRR and GoBGP, RPKI caches of FRR, BIRD and GoBGP,
  GoBGP `local-as`, FRR `ttl-security hops`, and FRR `network` lines with a
  route-map that only sets fixed values. It warns where the other daemon
  behaves differently. For BIRD BFD and BMP, route installation,
  redistribution, VRF and SRv6 statements, the report now names the setting
  to use by hand.
