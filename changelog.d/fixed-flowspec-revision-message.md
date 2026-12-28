### Fixed

- When guarded FlowSpec adds and deletes fail on a revision mismatch, the error
  now prints the held revision as a number instead of `Some(N)`. When the key
  has no admission revision, it says so and gives the expected revision. The
  error reason stays `REVISION_MISMATCH`.
