### Fixed

- Fold the largest exact-export encoded length across paced probe slices and
  sync probe collectors before storing a shared unicast probe cache entry,
  removing the remaining full-table length scan in
  `SharedUnicastProbeCache::store` for cold, invalidated-proof, and ruled
  variant clean export-policy transitions.
