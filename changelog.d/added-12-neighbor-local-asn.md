### Added

- Set eBGP `local_asn` per neighbor or group, including dynamic and
  route-server clients. OPEN, OTC, `remove_private_as = "replace"`, BMP Peer
  Up, gNMI `Get`/`Subscribe` and `rbgp neighbor`/`peer-group` use it. Loop
  checks use both ASNs.
- Choose how to prepend with
  [`local_asn_mode`](../docs/reference/configuration.md#local-asn-override-local_asn-and-local_asn_mode).
  Route-server clients require the default `replace` and skip automatic
  prepends. FRR import maps `local-as X` to `prepend-both` (including storage
  and import policy), `no-prepend` alone to `keep-global` and `no-prepend
  replace-as` to `replace`.
  BIRD import maps a different local AS on an eBGP protocol to `local_asn`
  and warns about a different local AS on iBGP.
