### Fixed

- Import explain now stores a single copy of the pre-policy communities
  and AS path for prefixes announced in the same UPDATE. `cache_size`
  still limits decisions per session, not bytes.
