### Added

- Set eBGP `local_asn` on peers or groups, including dynamic and RS clients.
  OPEN, OTC, private-AS replacement, BMP Peer Up, gNMI and CLI use it.
  Loop checks use both ASNs. RS clients require `replace` (default) and
  skip automatic prepends. [AS path modes](../docs/reference/configuration.md#local-asn-override-local_asn-and-local_asn_mode):
  FRR `local-as X` maps to `prepend-both` (also on import), `no-prepend`
  to `keep-global`, `no-prepend replace-as` to `replace`. BIRD maps a
  different local AS on eBGP and warns on iBGP.
