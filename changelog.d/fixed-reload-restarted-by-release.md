### Fixed

- An export policy reload that runs in batches no longer finishes in one long
  step as soon as more than 4,096 routes change behind it, for example when a
  restart wait ends and its routes are released. It starts over in batches, up
  to three times, before it uses the single step. See
  [paced-job fallbacks](../docs/reference/operations.md#paced-job-fallbacks).
