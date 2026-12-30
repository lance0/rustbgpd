### Fixed

- `[policy.explain]` now bounds each session's remembered evicted-key set to
  `min(4 * cache_size, 2,097,152)` entries instead of always permitting up to
  2,097,152 entries regardless of `cache_size`, cutting per-session eviction
  tracking at the default `cache_size = 4096` from up to 38–72 MB down to
  about 310–550 KB while preserving conservative `EVICTED` answers after
  overflow.
