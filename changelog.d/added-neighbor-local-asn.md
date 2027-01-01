### Added

- Set eBGP `local_asn` per neighbor or group, including dynamic and
  route-server clients. OPEN, outbound prepends, OTC, `remove_private_as =
  "replace"`, BMP Peer Up, gNMI `Get`/`Subscribe` and `rbgp
  neighbor`/`peer-group` use it. Loop checks use both ASNs.
- `local_asn_mode` requires `local_asn`. Default `replace` (required on
  route-server clients) matches BIRD `local ... as X` and FRR `local-as X
  no-prepend replace-as`. `keep-global` sends `[local_asn, global.asn]`. Both
  keep received paths intact. `prepend-both` also prepends locally for storage
  and import policy, not first-AS, loop, origin or ASPA checks (including
  revalidation), pre-policy views or BMP/MRT. A mode change resets only that
  peer. FRR import maps `local-as X` to `prepend-both`, `no-prepend` alone to
  `keep-global`.
