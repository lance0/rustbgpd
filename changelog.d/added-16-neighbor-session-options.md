### Added

- Accept a received route that holds our own AS, up to 10 times per neighbor or
  group, with
  [`allow_own_as`](../docs/reference/configuration.md#own-as-in-a-received-path-allow_own_as),
  for sites that share an AS behind a provider. The default still refuses it.
  The importer translates FRR `allowas-in`, BIRD `allow local as N` and GoBGP
  `allow-own-as`.
- Put our AS in place of the neighbor's in exported paths with
  [`as_override`](../docs/reference/configuration.md#as-override-on-export-as_override),
  so that a provider can connect sites that share an AS. eBGP only. The
  importer translates FRR `as-override` and GoBGP `replace-peer-as`. It
  warns about FRR settings that differ: an `allowas-in` number per family, and
  `as-override` together with `local-as`.
- Dial a neighbor on another TCP port with
  [`remote_port`](../docs/reference/configuration.md#connecting-to-the-neighbor).
  The importer translates it from FRR, BIRD and GoBGP.
- Let a neighbor open the connection and never dial it with
  [`passive`](../docs/reference/configuration.md#connecting-to-the-neighbor).
  The importer translates it from FRR, BIRD and GoBGP.
- Set how soon rustbgpd dials a neighbor again with
  [`connect_retry_time`](../docs/reference/configuration.md#connecting-to-the-neighbor),
  1 to 300 seconds. The importer translates it from FRR, BIRD and GoBGP and
  reports that rustbgpd doubles the wait on repeated failures.
