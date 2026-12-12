### Fixed

- Setting `[bmp] sys_name = ""` now substitutes the default `rustbgpd` name so
  BMP Initiation messages always include both `sysDescr` and `sysName` TLVs
  ([RFC notes](../docs/reference/rfc-notes.md#rfc-7854--bmp)).
- Periodic BMP Stats Reports are now skipped instead of sent with zero
  statistics when no counters are available for a peer on that tick (such as an
  EVPN-only peer or an Add-Path-receive peer without rejected-route retention
  when the RIB stats query misses its deadline); skipped reports increment
  `bmp_source_drops_total{reason="no_stats_available"}`
  ([BMP metrics](../docs/reference/operations.md#bmp)).
- MRT RIB snapshot readers, `rbgp diff snapshot from-mrt`, and `rbgp diff` now
  zero out nonzero host bits in IPv4 and IPv6 prefixes, preventing false
  divergent pairs against live canonical routes.
