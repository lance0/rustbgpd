### Fixed

- `[policy.explain]` tracks at most four times `cache_size` evictions per
  session (ceiling 2,097,152). At 4,096 entries, memory falls from up to 38–72
  MB to about 310–550 KB. Unknown keys still give `EVICTED` after overflow.
