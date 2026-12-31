### Fixed

- Neighbor selectors now accept configured link-local interface names containing
  `:` aliases or `%` alternative-name characters. Configuration and transport
  resolution already accepted such names, but API reads and mutations refused
  them as invalid selectors.
