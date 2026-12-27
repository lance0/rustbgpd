### Changed

- Large configuration reloads no longer scan the full policy registry for
  each file or the full source list for each dataset. Recording history
  checks only the newest snapshot for duplicates instead of decoding all
  retained snapshots.
- Rendering configurations with many short inline policies no longer searches
  the whole document for each policy. Descriptions that contain internal
  marker names now survive configuration export and persistence.
