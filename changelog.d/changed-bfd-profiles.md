### Changed

- SIGHUP can add and attach [BFD
  profiles](../docs/reference/reload-matrix.md#bfd_profiles), edit or remove
  unused ones and change an existing range's `bfd` in one reload. Transactions
  accept profile definitions alone. For edits to a profile in use, check the
  log or `rbgp config last-reload` for second-reload advice after the last
  user moves.
