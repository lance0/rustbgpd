### Fixed

- Import explain now stores a single copy of the pre-policy communities
  and AS path for prefixes announced in the same UPDATE. Consecutive
  decisions with identical policy edits also share those edits, including
  community removal lists. `cache_size` still limits decisions per session,
  not bytes.
