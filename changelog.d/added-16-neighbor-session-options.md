### Added

- [Neighbor and group settings](../docs/reference/configuration.md#connecting-to-the-neighbor):
  `remote_port` selects the TCP port, `passive` stops dialing and
  `connect_retry_time` sets the retry delay (1–300 seconds, doubled on
  repeated failures). Import supports FRR, BIRD and GoBGP.
- For sites sharing an AS, `allow_own_as` accepts up to ten occurrences of
  our AS (default none). On eBGP `as_override` replaces the peer AS with
  ours on export. Import maps FRR `allowas-in` and `as-override`, BIRD
  `allow local as N` and GoBGP `allow-own-as` and `replace-peer-as`. Check
  warnings for per-family FRR counts or `as-override` with `local-as`.
