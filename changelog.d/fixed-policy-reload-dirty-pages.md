### Fixed

- When many routes change during export-policy preparation, the RIB now
  repairs the saved route list in pages before switching policies. This
  lets it serve operator reads between pages without publishing partial
  changes.
