### Changed

- [`rbgp config import`](../docs/cookbook/route-server-migration.md#imported-setting-coverage)
  translates FRR BFD profiles and attachments, BMP collectors and RPKI caches
  with their intervals, and warns where FRR behaves differently. For BIRD and
  GoBGP BFD, BMP and RPKI, GoBGP `local-as`, route installation,
  redistribution, VRF and SRv6 statements, the report now names the setting
  to use by hand.
