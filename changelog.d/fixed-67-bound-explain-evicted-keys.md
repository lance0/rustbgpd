### Fixed

- `[policy.explain]` tracks at most four times `cache_size` evictions per
  session (ceiling 2,097,152). Unknown keys still give `EVICTED` after overflow.
