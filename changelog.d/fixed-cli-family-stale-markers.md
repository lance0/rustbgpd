### Fixed

- `rbgp rib vpn`, `rib labeled`, `rib rtc` and `rib bgpls` show the leading
  `S` (GR stale) or `L` (LLGR stale) marker column on human listings when
  any row is stale, matching `rbgp rib`; fresh tables are unchanged. JSON
  rows already carried `stale` and `llgr_stale`.
