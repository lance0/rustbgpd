### Fixed

- `rbgp rib --explain` and `rib lookup` show ASPA `valid`, `unknown` and
  `invalid` when present for winners and candidates. See the [route-server
  recipe](../docs/cookbook/route-server.md#mark-then-reject-aspa-invalid-paths).
  When eBGP wins a tie, injected routes show as local, not iBGP; reason code
  unchanged.
- Import explain reports `withdrawn`, not `permit`, for plain or Add-Path
  unicast omitted at enhanced refresh end or timeout. `CACHE_DISABLED` and
  nonzero CLI exit apply even with a path ID. Canceling a Route Target or Route
  Origin staged in another extended-community encoding no longer prints
  duplicate statement changes.
