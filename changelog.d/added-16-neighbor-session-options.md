### Added

- For sites sharing an AS, set
  [`allow_own_as`](../docs/reference/configuration.md#own-as-in-a-received-path-allow_own_as)
  per neighbor or group to accept up to ten occurrences of our AS (default
  none). Import recognizes FRR `allowas-in`, BIRD `allow local as N` and GoBGP
  `allow-own-as`.
- On eBGP,
  [`as_override`](../docs/reference/configuration.md#as-override-on-export-as_override)
  replaces the peer AS with ours on export. Import maps FRR `as-override` and
  GoBGP `replace-peer-as` and warns on per-family FRR `allowas-in` counts or
  `as-override` with `local-as`.
- [Connection
  settings](../docs/reference/configuration.md#connecting-to-the-neighbor)
  import from FRR, BIRD and GoBGP: `remote_port` selects the TCP port,
  `passive` disables dialing and `connect_retry_time` sets the retry delay
  (1–300 seconds). Import notes that repeated failures double the wait.
