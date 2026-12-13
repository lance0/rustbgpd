### Fixed

- LLGR-stale routes can no longer be stripped of staleness by an export policy
  that removes `65535:6` (`LLGR_STALE`). Export now preserves pre-policy LLGR
  staleness across unicast and multiprotocol families, re-attaches `LLGR_STALE`
  on every permitted readvertisement, and toward non-LLGR iBGP peers always
  attaches `NO_EXPORT` and sets `LOCAL_PREF` to `0` (RFC 9494 §4.3, §4.6).
  Outbound attribute caches and route-change checks also separate fresh and
  LLGR-stale routes with equal post-policy attributes, and
  `rbgp rib advertised --explain` reports the enforced wire attributes,
  including when the policy itself adds `65535:6` to a fresh route.
