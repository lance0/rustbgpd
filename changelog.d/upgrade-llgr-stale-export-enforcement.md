### Upgrade notes

- Export policies that remove `65535:6` (`LLGR_STALE`) via `.rpol` or TOML
  `set_community_remove` can no longer make an LLGR-stale route appear fresh to
  downstream peers. Wire export now enforces `LLGR_STALE` on every permitted
  readvertisement of a stale route, and toward non-LLGR iBGP peers also
  enforces `NO_EXPORT` and `LOCAL_PREF 0` (RFC 9494 §4.3, §4.6). See the
  [rpol actions reference](../docs/reference/rpol-language.md#actions).
